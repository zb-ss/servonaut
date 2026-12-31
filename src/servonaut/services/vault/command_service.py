"""Composition facade for native-vault CLI, TUI, and SSH consumers.

This module is deliberately the only place that joins local custody, signed
transport, verified vault records and process-private SSH agents.  It exposes
no private key bytes outside the short-lived decryption operation.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime as datetime_module
import functools
import hmac
import inspect
import logging
import math
import os
import platform as platform_module
import re
import secrets
import shlex
import stat
import tempfile
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Iterator, Mapping, MutableMapping, Sequence, TypeVar

from servonaut.config.manager import ConfigManager
from servonaut.services.api_client import APIClient
from servonaut.services.api_client import APIError, ClientUpdateRequiredError
from servonaut.services.auth_service import AuthService
from servonaut.services.retry_after import retry_after_seconds
from servonaut.services.team_service import TeamService
from servonaut.utils.validation import ValidationError

from .newer_vault import recovered_elsewhere
from .chain import OwnIdentity, VaultRefused
from .identity_keys import OwnRecord, check_own_record
from .display import NumberNoted
from .identity_approval import shown_of
from . import crypto, newer_grants, safety_numbers, upgrade
from .identity_map import identities_of
from .app_keys import AppKeyItems, PersonalVaultNeedsUpdate, PersonalVaultUnopenable
from .app_update import client_switch, needs_app_update, update_needed_message, vault_called
from .device_approval import DeviceRefused
from .pending_reset import pending_reset, with_reset_device
from .device_approver import NOT_CONFIRMED_CODE, Approver
from .device_flow2 import NewComputer
from .auto_bind import is_personal_server
from .binding_reads import BindingReadsPaused, PersonalBindingReads
from .bindings import BindingDestinationChangedError, VaultBindingService
from .chain import FORMAT_TWO, VerifiedChain
from .ca_certificates import certificate_entry, is_revocable, login_labels, member_names, server_names
from .ca_client import CertificateAuthorityClient
from .ca_pins import CaPinMismatchError, CaPins
from .ca_enrollment import CaEnrollmentExecutor, EnrollmentResult, deliver_krl, enrollment_error_code
from .display import (
    IdentityApprovalRequest,
    key_change_not_allowed,
    key_change_notes,
    key_change_required,
    may_change_vault_key,
    note_people,
    own_identity_reported,
    shown_text,
    terminal_safe,
    vault_owner_label,
    vault_key_rotated_first,
)
from .errors import (
    NEWER_KEY_OLDER_VAULT,
    PERSONAL_HAS_NO_RECOVERY_KEY,
    PERSONAL_RECOVERY_KEY_NOT_YET,
    RECOVERY_KEYS_NOT_CHECKABLE,
    StartOverRefused,
    VaultAppUpdateNeeded,
    recovery_needs_second_factor,
    APP_KEY_NOT_SHOWN,
    DeviceReportError,
    NO_LOCAL_IDENTITY,
    RECOVERY_KEY_NOT_A_KEY,
    RECOVERY_KEY_NOT_THIS_IDENTITY,
    ESCROW_KEY_NOT_REGISTERED,
    RECOVERY_KEY_TYPO,
    SERVER_MOVED_SINCE_BINDING,
    VAULT_ROTATION_FAILED,
    VAULT_ROTATION_NOT_PERMITTED,
    KEY_ASSIGNMENTS_CHANGED,
    KEY_IN_USE_ON_SERVICE,
    KEY_USAGE_MISSING,
    OWN_SERVER_KEY_REFUSED,
    OWN_SERVER_PERSONAL_VAULT_ONLY,
    OWN_SERVER_TEAM_KEY_REFUSED,
    OWN_SERVER_VAULT_NOT_MANAGED,
    UNBIND_NOT_AVAILABLE,
    VAULT_UNREADABLE,
    HostKeysNeeded,
    VaultDuplicateKey,
    VaultKeyInUse,
    VaultRecoveryNotConfirmed,
    VaultDeviceRejected,
    VaultUserError,
    keys_of_another_account,
    is_transport_failure,
    loggable_failure,
    vault_failure_reason,
)
from .grant_processor import GrantProcessor, describe_run
from .identity_review import IdentityReview, RunAnswers
from .identity_client import (
    IdentityClient, IdentityProtocolError, NoLocalIdentityError, RecoveryKeyMismatchError, ResetDeviceGoneError,
    device_platform, platform_value,
)
from .identity_store import IDENTITY_EXISTS, IdentityStore, IdentityStoreError, home_relative
from . import recovery_key_admin
from . import recovery_reminder, recovery_setup
from .recovery_keys import ShownRecoveryKey, check_label, grant_recovery_keys, keys_needing_grant
from .removed_keys import RecoveryKeyAnswer
from . import key_change_items, newer_items
from .items import APP_KEY_TYPES, ITEM_TYPES, VaultItemService, clean_item_name, one_run_of_removals
from .key_change_questions import KeyChangeAnswer
from .local_state import LocalStateError, VaultLocalState
from . import background, onboarding, reset_device, reset_wait
from . import recovery_read, recovery_use
from .removal import StartOverFlow, recovery_key_labels, seen_gone_in_this_run
from .start_over import (
    StartOverConfirmation,
    StartOverResult,
    StartOverReview,
    is_closed_personal,
    needs_holder_names,
)
from .personal_targets import CUSTOM_PROVIDER, instance_target, personal_target
from .platform_support import require_vault_platform
from .known_hosts import TeamKnownHosts
from servonaut.services.shared_servers import own_twin, team_id_text
from servonaut.services.ssh_host_keys import trusted_host_keys
from . import reset_impact
from .reset_impact import ResetImpact
from .roster_pins import RosterPins
from .reported_holder import saved_under
from .state_lock import StateLockError
from .newer_items import VaultItemRefused
from .own_keys import OwnKeys, OwnKeysResult
from .removed_keys import may_remove, short_id
from .rotation import RotationService, listed_member_name, signer_advice
from .rotation2 import noted_still_listed
from ..format2_switch import switch_of
from .provider import ServonautVaultProvider
from .ssh_agent import PrivateSshAgent
from .team_vault_client import (
    TeamVaultClient,
    VaultChangedMeanwhileError,
    VaultIdentityApprovalNeeded,
    VaultRecoveryUnfinished,
    VaultRotationBlockedError,
    VaultIdentityMissingError,
    VaultItemNotTrustedError,
    VaultItemSignerNotApproved,
    VaultKeyReportedError,
    VaultNoAccessError,
    VaultStateError,
    _positive_int,
    _uuid,
    current_identity,
    is_personal_scope,
    require_current_grant,
    identity_encryption_public,
    identity_signing_seed,
)
from .vault_runs import ends_the_requests, failed_run, stops_every_vault


logger = logging.getLogger(__name__)

#: Kept in a member's row until it is handed out, never part of --json.
_NUMBER_NOTE = "number_note"
_T = TypeVar("_T")

# Why a vault listed as personal can fail its check; other errors are not about the vault.
_PERSONAL_ROW_FAULTS = (
    ClientUpdateRequiredError, crypto.IntegrityError, crypto.VaultCryptoError, KeyError, TypeError, ValueError,
)

_CAP_ITEM_USAGE = "item_usage"
_CAP_OWN_SERVER_TEAM_KEYS = "own_server_team_keys"
_CAP_DELETE_REFUSES_BOUND = "delete_refuses_bound"
_USAGE_BATCH = 500

RESET_ALREADY_WAITS = (
    "a reset of your vault identity is already waiting here: confirm or cancel it with the link in the e-mail")
BREAK_GLASS_NOT_RECORDED = (
    "the logins were reported, but this computer could not record that; a later scan may report them again"
)


@dataclass(frozen=True)
class _KeyChecks:
    """How a vault's keys are reviewed and deleted: read once from the vault object."""

    usage_endpoint: bool
    refuses_bound: bool
    can_unbind: bool


def _lookup(usages: Mapping[str, dict[str, Any]], item_id: str) -> dict[str, Any] | None:
    """A key's usage by id; the service answers with lowercase ids."""
    found = usages.get(item_id)
    return found if found is not None else usages.get(item_id.lower())

# SSH keys whose names a picker decrypts; beyond this they show by fingerprint.
_NAMED_KEY_CHOICES = 50
# Items a picker fetches at once, and the longest name in its labels.
_KEY_NAME_FETCHES = 6
_KEY_LABEL_NAME_MAX = 80
# Personal server bindings checked at once before removing a key.
_KEY_USAGE_FETCHES = 6
# A picker's mark for a key whose item failed verification.
_UNVERIFIED_KEY = object()

# Work an SSH CA enrolment job can do on a host.
_ENROLLMENT_KINDS = frozenset({"enroll", "refresh", "unenroll"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _job_params(fetched: Mapping[str, Any]) -> Mapping[str, Any]:
    params = fetched.get("params") or fetched.get("enrollment") or fetched
    if not isinstance(params, Mapping):
        raise RuntimeError("CA enrollment has invalid parameters")
    return params


def _closed_job_error(exc: APIError | None = None, *, job_status: Any = None) -> VaultUserError | None:
    """What to tell the user about a job that can no longer be carried out."""
    if exc is not None:
        details = exc.details if isinstance(exc.details, Mapping) else {}
        if exc.status == 410:
            job_status = "expired"
        elif exc.status == 409 and exc.code == "already_claimed":
            job_status = details.get("status") or "claimed"
        else:
            return None
    if job_status == "cancelled":
        return VaultUserError("this SSH certificate job was cancelled in the web app; run the command again to start a new one")
    if job_status == "expired":
        return VaultUserError("this SSH certificate job expired; run the command again to start a new one")
    if job_status == "claimed":
        return VaultUserError(
            "this SSH certificate job is already being carried out; it finishes from the device that claimed it"
        )
    if job_status in {"succeeded", "failed", "rolled_back"}:
        return VaultUserError("this SSH certificate job has already finished; run the command again to start a new one")
    return None


def normalized_cidrs(values: Sequence[str]) -> list[str]:
    """Validate break-glass source networks strictly; at least one is required."""
    import ipaddress

    networks: list[str] = []
    for value in values:
        text = str(value).strip()
        if "%" in text:
            raise VaultUserError(
                f"break-glass source network must not contain an IPv6 zone identifier: {text[:64]!r}"
            )
        try:
            parsed = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            try:
                canonical = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise VaultUserError(
                    f"break-glass source network is not a valid CIDR: {str(value)[:64]!r}"
                ) from exc
            raise VaultUserError(
                f"break-glass source network has host bits set; use {canonical} instead of {text[:64]!r}"
            ) from exc
        min_prefix = 8 if parsed.version == 4 else 16
        if parsed.prefixlen < min_prefix:
            raise VaultUserError(
                f"break-glass source network {parsed} is too broad (minimum /8 for IPv4, /16 for IPv6)"
            )
        network = str(parsed)
        if network not in networks:
            networks.append(network)
    if not networks:
        raise VaultUserError("a break-glass key needs at least one --from-cidr source network")
    return networks


_normalized_cidrs = normalized_cidrs


def _enrollment_error_code(error: BaseException) -> str:
    """A short snake_case reason for a failed enrollment report; never server text."""
    return enrollment_error_code(error)


@dataclass
class VaultSshLease:
    """Connection-only metadata for an agent-held native credential."""

    source: str
    identity_agent: str
    certificate_path: str | None
    known_hosts_path: str
    login_user: str
    host_keys: tuple[str, ...]
    public_key: str
    identity_file: str
    vault_id: str | None
    vault_item_id: str | None
    binding: dict[str, Any] | None
    _agent: PrivateSshAgent
    # The destination the pinned known_hosts entry names; connect exactly there.
    target_host: str | None = None
    target_port: int | None = None

    def close(self) -> None:
        try:
            self._agent.close()
        finally:
            try:
                Path(self.identity_file).unlink(missing_ok=True)
            except OSError:
                pass
        # Both files are generated uniquely for this lease.  Removing them
        # after closing the agent prevents later connections from inheriting
        # a stale certificate or host-trust snapshot.
        for value in (self.certificate_path, self.known_hosts_path):
            if value:
                Path(value).unlink(missing_ok=True)


@dataclass
class PendingIdentityReset:
    """Unstored replacement retained until the e-mail confirmation is verified."""

    replacement: Any
    expires_at: str
    #: Confirmations in a row that could not be used.
    unusable: int = 0
    #: Polls in a row past the deadline that read nothing.
    unread: int = 0


def _check_recovery_key(value: str) -> None:
    """Refuse a recovery key that cannot be right, saying how it is wrong."""
    try:
        crypto.parse_recovery_key(value)
    except crypto.VaultCryptoError as exc:
        if not crypto.normalize_recovery_key(value).startswith("SVRK1-"):
            raise VaultUserError(RECOVERY_KEY_NOT_A_KEY) from exc
        raise VaultUserError(RECOVERY_KEY_TYPO) from exc


def _host_outcome(outcomes: list[dict[str, Any]], server_id: str) -> dict[str, Any]:
    """The per-host row of an SSH key rotation (every prepared host has one)."""
    return next(outcome for outcome in outcomes if outcome["server_id"] == server_id)


@contextlib.contextmanager
def _after_key_change(key_change: Mapping[str, Any] | None) -> Iterator[None]:
    """A failure inside also says that the vault key was changed before it."""
    try:
        yield
    except Exception as exc:
        if key_change is None:
            raise
        note_people(key_change)
        changed = vault_key_rotated_first({
            "vault_key_rotated": True, "members_skipped": key_change.get("skipped"),
            "first_recipients": key_change.get("first_recipients"),
            "no_longer_listed": key_change.get("no_longer_listed"),
            "reported_recovery_keys": key_change.get("reported_recovery_keys"),
            "recovery_key_change_notes": key_change_notes(key_change)})
        raise VaultUserError(f"{vault_failure_reason(exc).rstrip('.')}. {changed}") from exc


async def _remove_key_best_effort(executor: Any, login: str, public_key: str) -> str | None:
    """Remove *public_key* from one host's login; why it stayed, or ``None`` once removed."""
    try:
        await executor.remove_authorized_key(login, public_key)
    except Exception as exc:  # reported per host, so it never hides the failure being undone
        logger.info("An unused SSH key could not be removed from a host after a failed rotation")
        return vault_failure_reason(exc)
    return None


@dataclass(frozen=True)
class KeyDeletion:
    """What deleting one key of a batch did (:meth:`VaultCommandService.delete_ssh_keys`)."""

    item_id: str
    deleted: bool
    error: Exception | None = None  # why it was kept: VaultKeyInUse, VaultUserError or another failure


class _KeyChangeAnswers:
    """What the key changes of one run ask, and the answers, each for one vault and one thing."""

    def __init__(self, ask: Callable[[Any], Any]) -> None:
        self._ask = ask
        self._answers: dict[tuple[str, tuple[object, ...]], Any] = {}
        self._labels: dict[str, str] = {}
        #: Set where the run goes over several vaults: every question then names its vault.
        self.name_the_vault = False

    def seen(self, vault: Mapping[str, Any]) -> None:
        vault_id = str(vault.get("vault_id"))
        self._labels[vault_id] = (
            f"In {vault_owner_label({'vault': vault})} (id {terminal_safe(vault_id)}):")

    def for_vault(self, vault_id: str) -> Callable[[Any], Any]:
        """The callback for a key change of this vault; a change tried again asks no answered thing twice."""
        async def ask(question: Any) -> Any:
            key = (vault_id, question.about)
            if question.about and key in self._answers:
                return self._answers[key]
            if self.name_the_vault:
                line = self._labels.get(vault_id, f"In the vault {terminal_safe(vault_id)}:")
                question = replace(question, lines=(line, *question.lines))
            answered = self._ask(question)
            answer = await answered if inspect.isawaitable(answered) else answered
            if question.about:
                self._answers[key] = answer
            return answer

        return ask


class _ApprovalCounter:
    """Wrap an approval callback, count the identities it approved and share this run's answers.

    A grant-flow question about an identity (status ``granted`` or
    ``identity_changed``) is not asked again after the person declined it, or
    after the review of the same vault approved it, but only for the same user,
    identity id and safety number (and, for an approval, the same vault). A
    member-access question (``awaiting_approval``) is always its own question:
    it is neither answered by the review nor remembered when declined.
    """

    _REVIEW_COVERS = frozenset({"granted", "identity_changed"})

    def __init__(self, selected: Any, key_change: Any = None) -> None:
        self._selected = selected
        #: What a key change of this run is handed; empty where nobody is asked about items.
        self.key_change = None if key_change is None else _KeyChangeAnswers(key_change)
        self.changed_approved = 0
        #: Sentences about recovery keys, said once: marked only when the run is handed over.
        self.untold: list[tuple[str, list[str]]] = []
        self.answers = RunAnswers()
        self.vault_id = ""
        # Why the service refuses this identity's recovery key grants, once it did.
        self.recovery_refusal: str | None = None
        #: Why the vault of this run entry could not be read again after its key was changed.
        self.unread: Exception | None = None

    @property
    def unattended(self) -> bool:
        """The app's own run: nobody started it, and nobody is shown what it has to say."""
        return self._selected is None

    def rotating(self, vault_id: str) -> dict[str, Any]:
        """What a key change of this vault is handed beside the vault itself."""
        asked = {} if self.key_change is None else {"ask": self.key_change.for_vault(vault_id)}
        return {**asked, "unattended": True} if self.unattended else asked

    async def __call__(self, entry: Mapping[str, Any], safety_number: str, changed: bool) -> Any:
        recipient = None if isinstance(entry, IdentityApprovalRequest) or not isinstance(entry, Mapping) else entry.get("identity")
        identity_id = str(recipient.get("identity_id")) if isinstance(recipient, Mapping) else None
        user_id = entry.get("user_id") if isinstance(entry, Mapping) else None
        # Without an integer user id nothing is reused: the question is simply asked.
        if identity_id is not None and isinstance(user_id, int) and not isinstance(user_id, bool):
            if str(entry.get("status")) in self._REVIEW_COVERS:
                if self.answers.declined(user_id, identity_id, safety_number):
                    return False
                if self.answers.approved_in(self.vault_id, user_id, identity_id, safety_number):
                    return True  # the review of this vault just approved exactly this user, identity and number
        else:
            user_id = None
        accepted = self._selected(entry, safety_number, changed)
        if inspect.isawaitable(accepted):
            accepted = await accepted
        if (
            identity_id is not None and user_id is not None and not accepted
            and str(entry.get("status")) in self._REVIEW_COVERS
        ):
            self.answers.record(self.vault_id, user_id, identity_id, safety_number, False)
        if accepted and changed:
            self.changed_approved += 1
        return accepted


async def _process_vault_grants(
    service: Any, vault: dict[str, Any], ask: Any, approvals: _ApprovalCounter,
    blocked: dict[str, VaultRotationBlockedError],
) -> dict[str, Any]:
    approvals.vault_id = str(vault.get("vault_id"))
    if approvals.key_change is not None:
        approvals.key_change.seen(vault)
    approved: list[dict[str, Any]] = []
    waiting: list[dict[str, Any]] = []
    blockers = service.vaults.access_blockers(vault)
    while blockers:
        outcome = await service.identity_review.review(vault, blockers, ask, approvals.answers)
        approved += outcome["approved"]
        waiting = outcome["pending"]
        if not outcome["approved"]:
            break
        blockers = service.vaults.access_blockers(vault)
    if blockers:
        run = describe_run({"accepted": [], "skipped": [], "pending_confirmation": []}, vault)
        run["identity_approvals"] = {"approved": approved, "pending": waiting}
        run["vault_blocked"] = True
        run["grants_processed"] = False
        return run
    is_administrator = vault.get("my_role") in {"owner", "admin"}
    grant_flow = (
        is_administrator and vault.get("permissions", {}).get("grant") is True
        and service.config.vault.auto_grant is True
    )
    rest = [
        item for item in service.vaults.pending_identities(vault)
        if not (grant_flow and not item.retired and GrantProcessor.prompts_for(
            next((
                row for row in vault.get("roster", [])
                if isinstance(row, Mapping) and row.get("user_id") == item.user_id
            ), None)
        ))
    ]
    outcome = await service.identity_review.review(vault, rest, ask, approvals.answers)
    approved += outcome["approved"]
    waiting = outcome["pending"]
    reported_items = earlier_change = keys_line = unnamed = None
    key_notes: list[str] = []
    held = False
    first: list[Any] | None = None
    rotation = vault.get("rotation", {})
    reported_keys: list[Any] = []
    left_out: list[Any] = []
    gone: list[Any] = []
    rotated_now = False
    unread: Exception | None = None
    if (
        is_administrator and may_change_vault_key(vault)
        and ((isinstance(rotation, Mapping) and rotation.get("required") is True)
             or await _owes_removal_change(service, vault)
             or recovery_use.key_change_owed(service.vaults, vault))
    ):
        try:
            taken = service.vaults.key_change_due(str(vault["vault_id"])) is True
            rotated = await service.rotation.rotate(str(vault["vault_id"]), **approvals.rotating(str(vault["vault_id"])))
            left_out = (rotated or {}).get("skipped") or []
            reported_keys = (rotated or {}).get("reported_recovery_keys") or []
            rotated_now = True
            reported_items = (rotated or {}).get("reported_items_note")
            earlier_change = (rotated or {}).get("earlier_change")
            keys_line = (rotated or {}).get("recovery_keys_line")
            key_notes = key_change_notes(rotated)
            unnamed = (rotated or {}).get("unnamed_holders_note")
            first = (rotated or {}).get("first_recipients")
            gone = (rotated or {}).get("no_longer_listed") or []
            newer_rule = key_change_items.switched_on(service.vaults)
            if taken or newer_rule:
                # The rest of this run must not use the key that was just replaced.
                try:
                    vault = await service.vaults.fetch_vault(str(vault["vault_id"]))
                except Exception as exc:
                    if not newer_rule:
                        raise
                    # The change stands and is still said; only the rest of this vault's part is left.
                    unread = approvals.unread = exc
                    grant_flow, held = False, True
                else:
                    is_administrator = vault.get("my_role") in {"owner", "admin"}
                    grant_flow = grant_flow and is_administrator and vault.get("permissions", {}).get("grant") is True
        except VaultRotationBlockedError as exc:
            exc.vault_id = str(vault["vault_id"])
            blocked[exc.vault_id] = exc
            if isinstance(exc, recovery_use.VaultNoItemOpensError):  # nobody is given that key
                grant_flow, held = False, True
    if not approvals.unattended and _verified_newer(service.vaults, str(vault.get("vault_id"))):
        key_notes += _recognised(service.vaults, str(vault["vault_id"]))
    if grant_flow:
        run = await service.grants.process_auto_grants(vault, approval=ask)
    else:
        run = describe_run({"accepted": [], "skipped": [], "pending_confirmation": []}, vault)
    # A rotation of this run says whom it left out, also when no grants were processed.
    run["skipped"] = [*(run.get("skipped") or []), *(row for row in left_out if row not in (run.get("skipped") or []))]
    recovery = {} if held else await _catch_up_recovery_keys(service, vault, approvals, reread=rotated_now)
    run.update(recovery)
    # Set here, never taken from a service response, so what people are told is this client's own finding.
    run.pop("vault_failed", None)
    run.pop("reported_items_note", None)
    run.pop("earlier_change", None)
    run.pop("rotation_not_allowed", None)
    run.pop("recovery_keys_line", None)
    run.pop("recovery_key_change_notes", None)
    run.pop("unnamed_holders_note", None)
    run.pop("reported_recovery_keys", None)
    run.pop("first_recipients", None)
    run.pop("no_longer_listed", None)
    if unread is not None:
        run["access_counts"] = {}  # nobody was looked at after the change
        run["vault_failed"] = {**failed_run(vault, unread)["vault_failed"], "key_changed": True}
    if first is not None:
        run["first_recipients"] = first
    if gone:
        run["no_longer_listed"] = gone
    if reported_keys:
        run["reported_recovery_keys"] = reported_keys
    if unnamed:
        run["unnamed_holders_note"] = unnamed
    if keys_line:
        run["recovery_keys_line"] = keys_line
    if key_notes:
        run["recovery_key_change_notes"] = key_notes
    if is_administrator and key_change_required(vault) and not may_change_vault_key(vault):
        run["rotation_not_allowed"] = key_change_not_allowed(vault, reported=_own_reported(service, vault))
    if reported_items:
        run["reported_items_note"] = reported_items
    # A change whose answer was lost, settled by one of this run's reads.
    take = getattr(service.vaults, "take_earlier_change", None)
    earlier_change = earlier_change or (take(str(vault["vault_id"])) if callable(take) else None)
    if isinstance(earlier_change, str):
        run["earlier_change"] = earlier_change
    run["identity_approvals"] = {"approved": approved, "pending": waiting}
    run["vault_blocked"] = False
    run["grants_processed"] = bool(grant_flow)
    return run


def _own_reported(service: Any, vault: Mapping[str, Any]) -> bool:
    local = getattr(service.store, "identity", None)
    return own_identity_reported(vault, getattr(local, "user_id", None))


def _recognised(vaults: Any, vault_id: str) -> list[str]:
    """What a recovery recognised and nobody has been shown yet."""
    try:
        return recovery_use.take_recognised(vaults, vault_id)
    except Exception as exc:  # noqa: BLE001 - it stays noted and the next run says it
        logger.info("What a recovery recognised is not said yet (%s)", type(exc).__name__)
        return []


def _verified_newer(vaults: Any, vault_id: str) -> bool:
    """Whether the last read of this vault verified it as one of the newer format."""
    read = getattr(vaults, "newer_chain", None)
    chain = None if read is None else read(vault_id)
    return isinstance(chain, VerifiedChain) and chain.format == FORMAT_TWO


async def _catch_up_recovery_keys(
    service: Any, vault: Mapping[str, Any], approvals: _ApprovalCounter, *, reread: bool,
) -> dict[str, Any]:
    """Give the owner's own recovery keys the current vault key, once per vault and run.

    Returns what the run has to say about it: nothing unless a key got access
    now or still cannot open the vault.
    """
    newer = _verified_newer(service.vaults, str(vault.get("vault_id")))
    if not (vault.get("escrow") or newer) or approvals.recovery_refusal is not None:
        return {}
    # The service refuses a request of recovery keys only from such an identity.
    # For the newer format the same test as the reminder's: every listing that gets nothing sealed.
    if _own_reported(service, vault) or (
            newer and str(current_identity(service.store).identity_id) in service.vaults.roster.gone(vault)):
        kept = recovery_setup.waiting_for_identity(service.vaults, str(vault["vault_id"])) if newer else []
        return {"recovery_key_notes": kept} if kept else {}
    # Said by the key change that is due; nothing is sealed with the old key.
    if service.vaults.key_change_due(str(vault["vault_id"])) is True:
        return {}
    try:
        if newer:  # only the keys made and kept on this computer
            return await recovery_setup.finish_noted(
                service.vaults, str(vault["vault_id"]), approvals.untold, take_back=not approvals.unattended)
        if reread:
            vault = await service.vaults.get_vault(str(vault["vault_id"]))
        identity = current_identity(service.store)
        keys = keys_needing_grant(vault, identity)
        if not keys:
            return {}
        outcome = await grant_recovery_keys(service.vaults, vault, keys, identity)
    except Exception as exc:  # the rest of the run stands; the next one tries again
        # A reported identity is this request's answer, said once; it does not undo the run.
        refused = isinstance(exc, APIError) and exc.code in {"identity_compromised", "identity_unconfirmed"}
        if not refused and stops_every_vault(exc):
            raise
        reason = vault_failure_reason(exc)
        if refused:
            approvals.recovery_refusal = reason
        return {"recovery_keys_error": reason}
    said: dict[str, Any] = {}
    if outcome.granted:
        said["recovery_keys_granted"] = len(outcome.granted)
    if outcome.failed:
        said["recovery_keys_failed"] = len(outcome.failed)
    return said


def _update_needed(vault: Mapping[str, Any]) -> VaultAppUpdateNeeded:
    name = shown_text(vault.get("name") or "", "Unnamed vault")
    return VaultAppUpdateNeeded(update_needed_message(vault_called(vault, name)))


def _left_out_for_update(row: Mapping[str, Any]) -> dict[str, Any]:
    """The run entry of a vault this version does not open: nothing is asked about or changed."""
    return {
        "vault": dict(row), "accepted": [], "skipped": [], "pending_confirmation": [],
        "grants_processed": False, "needs_update": True,
    }


async def _run_vaults(
    service: Any, rows: list[dict[str, Any]], ask: Any, approvals: _ApprovalCounter,
    blocked: dict[str, VaultRotationBlockedError],
) -> tuple[list[dict[str, Any]], Exception | None]:
    """The run entries of several vaults, and what stopped the asking, if anything did."""
    runs: list[dict[str, Any]] = []
    stopped: Exception | None = None
    for row in rows:
        if stopped is not None:
            runs.append(failed_run(row, stopped))
            continue
        run, failure = await _run_vault(service, row, ask, approvals, blocked)
        runs.append(run)
        if failure is not None and (ends_the_requests(failure) or stops_every_vault(failure)):
            stopped = failure
    return runs, stopped


async def _run_vault(
    service: Any, row: dict[str, Any], ask: Any, approvals: _ApprovalCounter,
    blocked: dict[str, VaultRotationBlockedError],
) -> tuple[dict[str, Any], Exception | None]:
    """One vault of a run over several: its failure is its own run entry."""
    vault = row
    try:
        vault = await service.vaults.fetch_vault(row["vault_id"])
        run = await _process_vault_grants(service, vault, ask, approvals, blocked)
        failure, approvals.unread = approvals.unread, None
        return run, failure
    except Exception as exc:
        if stops_every_vault(exc) or service.store.identity is None:
            raise
        return failed_run(vault, exc), exc


async def _owes_removal_change(service: Any, vault: Mapping[str, Any]) -> bool:
    """Whether this run finishes a change owed for a removal made here.

    Only the owner's run does, and only once the removed key is seen gone.
    """
    owed = getattr(service.vaults, "removal_change_owed", None)
    if owed is None or not may_remove(vault) or owed(str(vault["vault_id"])) is not True:
        return False
    fresh = await service.vaults.get_vault(str(vault["vault_id"]))
    return not noted_still_listed(service.vaults, fresh, service.vaults._signed_in_user())


async def _retry_blocked_rotations(
    service: Any, runs: list[dict[str, Any]], blocked: dict[str, VaultRotationBlockedError],
    *, every_vault: bool,
    rotating: Callable[[str], Mapping[str, Any]],
) -> None:
    """Retry refused rotations after an approval; approving a changed identity can clear a refusal."""
    for blocked_id in list(blocked):
        try:
            rotated = await service.rotation.rotate(blocked_id, **rotating(blocked_id))
            said = {key: (rotated or {}).get(key)
                    for key in ("recovery_keys_line", "unnamed_holders_note", "first_recipients", "no_longer_listed",
                                "reported_items_note", "earlier_change")}
            for run in runs:
                if str((run.get("vault") or {}).get("vault_id")) == blocked_id:
                    run.update({key: line for key, line in said.items() if line is not None})
                    if notes := [*(run.get("recovery_key_change_notes") or ()), *key_change_notes(rotated)]:
                        run["recovery_key_change_notes"] = notes
        except VaultRotationBlockedError as exc:
            exc.vault_id = blocked_id
            blocked[blocked_id] = exc
        except Exception as exc:
            if not every_vault or stops_every_vault(exc):
                raise
            del blocked[blocked_id]
            _mark_failed(runs, blocked_id, exc)
            if ends_the_requests(exc):
                break
        else:
            del blocked[blocked_id]
            _say_reported_keys(runs, blocked_id, rotated)


def _say_reported_keys(runs: list[dict[str, Any]], vault_id: str, rotated: Any) -> None:
    keys = (rotated or {}).get("reported_recovery_keys")
    for run in runs:
        if keys and str((run.get("vault") or {}).get("vault_id")) == vault_id:
            run["reported_recovery_keys"] = keys


def _mark_failed(runs: list[dict[str, Any]], vault_id: str, exc: Exception) -> None:
    for run in runs:
        if str((run.get("vault") or {}).get("vault_id")) == vault_id:
            run["vault_failed"] = failed_run(run.get("vault") or {}, exc)["vault_failed"]


# A refusal about the vault identity has its own step, which comes first.
_IDENTITY_CODES = frozenset({"identity_unconfirmed", "identity_compromised"})


def _may_be_closed_vault(exc: BaseException) -> bool:
    """Whether a closed vault produces this failure: a refused read, or an unknown signer."""
    if isinstance(exc, APIError):
        return exc.status == 403 and exc.code not in _IDENTITY_CODES
    return isinstance(exc, crypto.UnknownSignerError)


def _explains_closed(command: Callable[..., Awaitable[_T]]) -> Callable[..., Awaitable[_T]]:
    """Say of a closed personal vault what the pickers say, where the command fails on it."""
    @functools.wraps(command)
    async def explained(self: VaultCommandService, *, vault_id: str, **given: Any) -> _T:
        async with self._explaining_closed(vault_id):
            return await command(self, vault_id=vault_id, **given)
    return explained


def _key_file_owner(facade: Any) -> int | None:
    """The account of the key file on this computer, when that can be read."""
    read = getattr(getattr(facade, "store", None), "stored_user_id", None)
    return read() if callable(read) else None


def _missing_identity_reason(store: Any) -> str:
    """Why no identity is unlocked, as the store words it."""
    reason = getattr(store, "missing_identity_reason", None)
    return reason() if callable(reason) else NO_LOCAL_IDENTITY


_ALREADY_OPEN = "You can already open this vault; no recovery is needed."


class VaultCommandService:
    """Concrete facade used by ``servonaut vault`` and ``servonaut ca``."""

    def __init__(
        self,
        api: Any,
        auth: Any,
        config: Any,
        store: IdentityStore | None = None,
        *,
        team_service: TeamService | None = None,
        remote_executor_factory: Callable[[Mapping[str, Any], VaultSshLease | None], Any] | None = None,
        native_provider: Any | None = None,
        secret_references: Mapping[str, Mapping[str, str]] | None = None,
        ssh_service: Any | None = None,
        connection_service: Any | None = None,
        ssh_ref_resolver: Any | None = None,
    ) -> None:
        require_vault_platform()
        self.api = api
        self.auth = auth
        self.config = config
        settings = config.vault
        # A store built here follows the Team Vault setting as it changes; an
        # injected one keeps its own key-storage policy.
        self._owns_store = store is None
        self.store = store or IdentityStore(allow_file_key_store=settings.allow_file_key_store)
        self.identity = IdentityClient(api, self.store, timeout=settings.request_timeout_seconds)
        self.state = VaultLocalState()
        self.pins = RosterPins(self._load_pins, update=self._update_pins)
        self.vaults = TeamVaultClient(api, self.store, self.pins, self.state)
        self.items = VaultItemService(api, self.vaults)
        self.app_keys = AppKeyItems(self.vaults, self.items, self.can_create_personal_vault)
        self.grants = GrantProcessor(self.vaults, strict_verification=settings.strict_verification)
        self.identity_review = IdentityReview(self.vaults)
        self.own_keys = OwnKeys(switch_of(api), api, self.identity, self.store, self.state)
        self.identity.observer = self.own_keys.observe
        self.vaults.own_keys = self.own_keys
        self.new_computer = NewComputer(
            switch_of(api), api, self.identity, self.store, self.state,
            user_id=self._user_id, account=lambda: auth.user_id,
            timeout=settings.request_timeout_seconds, first_pause=settings.approval_poll_initial_seconds,
            longest_pause=settings.approval_poll_max_seconds,
            stored=self._remember_local_custody, removed=self._forget_local_custody,
        )
        self.approver = Approver(
            switch_of(api), api, self.identity, self.store, self.state,
            timeout=settings.request_timeout_seconds)
        if switch_of(api).ready:
            api.before_signed = self.new_computer.before_signed
            api.after_signed = self.new_computer.after_signed
        self.rotation = RotationService(self.vaults, self.items, strict_verification=settings.strict_verification)
        self.bindings = VaultBindingService(api, self.vaults)
        # The user's own servers' bindings, reused briefly and paused after a refusal.
        self.binding_reads = PersonalBindingReads(
            ttl_seconds=settings.binding_read_cache_seconds,
            backoff_seconds=settings.binding_read_backoff_seconds,
            session=lambda: self.auth.access_token,
        )
        # Own servers whose binding was just found gone, per signing device (taken once by the connect flow).
        self._lost_team_keys: set[tuple[str, str, str]] = set()
        self.teams = team_service or TeamService(api)
        self.remote_executor_factory = remote_executor_factory
        self._secret_references: dict[str, dict[str, str]] = {}
        for name, reference in (secret_references or {}).items():
            self.cache_secret_reference(name, reference)
        self.native_provider = native_provider or ServonautVaultProvider(
            self.vaults, self.items, self._secret_reference,
        )
        self.ssh_service = ssh_service
        self.connection_service = connection_service
        self.ssh_ref_resolver = ssh_ref_resolver
        self._leases: list[VaultSshLease] = []
        # Bumped by every own-server binding made here (see binding_generation).
        self._binding_generation = 0
        self._pending_identity_reset: PendingIdentityReset | None = None
        self._reset_requesting = self._recovering = False
        #: Whether this service revoked the unused device of a reset, for the command to say.
        self.retired_unused_device = False
        self._unlock_listeners: list[Callable[[], Any]] = []
        self._removal_listeners: list[Callable[[int], Any]] = []
        # The identity object last announced to the listeners: a new object means a new unlock.
        self._announced_identity: Any = None
        self._device_pending_events: list[dict[str, Any]] = []
        self.has_existing_identity: bool = False
        self._device_pending_callback: Callable[[Mapping[str, Any]], Any] | None = None
        self._enrollment_requested_callback: Callable[[Mapping[str, Any]], Any] | None = None
        # SSH CA jobs already announced, per team: a rollover sends one event per
        # host, and one read of the job list covers them all.
        self._announced_enrollments: dict[str, set[str]] = {}
        # SSH key names for pickers, per (vault, item, revision): never key material.
        self._key_names: dict[tuple[str, str, Any], Any] = {}

    @classmethod
    def from_local_session(cls) -> "VaultCommandService":
        """Build the default facade after local auth/config have loaded safely."""
        require_vault_platform()
        manager = ConfigManager()
        config = manager.load()
        auth = AuthService()
        if not auth.is_authenticated:
            raise VaultUserError("Sign in with servonaut login before using the vault")
        api = APIClient(auth)
        from servonaut.services.bw_ssh_config_service import BwSshConfigService
        from servonaut.services.connection_service import ConnectionService
        from servonaut.services.ssh_ref_resolver import SshRefResolver
        from servonaut.services.ssh_service import SSHService

        ssh_service = SSHService(manager)
        connection_service = ConnectionService(manager)
        service = cls(api, auth, config, ssh_service=ssh_service, connection_service=connection_service)
        service.ssh_ref_resolver = SshRefResolver(
            BwSshConfigService(api), service.teams, ssh_service, vault_runtime=service,
        )
        from .background import unlock_vault_for_startup
        unlock_vault_for_startup(service)
        return service

    @property
    def store_path(self) -> Path:
        return Path(getattr(self.store, "_path", Path.home() / ".servonaut" / "vault" / "vault_keys.json"))

    def _apply_key_store_setting(self) -> None:
        """Pick up a Settings change to file key storage without a restart."""
        if self._owns_store:
            self.store.allow_file_key_store = bool(self.config.vault.allow_file_key_store)

    @property
    def is_unlocked(self) -> bool:
        """Whether the vault identity is unlocked, so native vault keys can be used."""
        return self.store.identity is not None

    @property
    def binding_generation(self) -> int:
        """Changes whenever this process binds one of the user's own servers to a key.

        A caller that remembers whose key an own server uses (see
        :meth:`credential_team`) checks again once it changed.
        """
        return self._binding_generation

    def unlock_existing_identity(self) -> bool:
        """Unlock persisted custody only after the caller opts into vault use.

        ``False`` means this device has no local Vault identity, so callers
        can still offer setup.  A present but invalid or account-mismatched
        store is a hard failure and must never be treated as a new device.
        """
        self._apply_key_store_setting()
        local = self.store.identity
        if local is None:
            if not self.store.has_persisted_identity():
                return False
            local = self.store.load()
        account_id = self.auth.user_id
        if isinstance(account_id, bool) or not isinstance(account_id, int) or account_id < 1:
            self.store.lock()
            raise VaultStateError("authenticated account id is unavailable for local vault custody")
        if local.user_id != account_id:
            self.store.lock()
            raise VaultStateError("local vault identity belongs to a different account")
        self._remember_local_custody()
        return True

    def _load_pins(self) -> Mapping[str, str]:
        return self.state.load().get("identity_pins", {})

    def _update_pins(self, change: Callable[[dict[str, str]], None]) -> None:
        self.state.update_identities(lambda state: change(state.setdefault("identity_pins", {})))

    async def _user_id(self) -> int:
        value = self.auth.user_id
        if value is None:
            value = await self.auth.fetch_user_id()
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise VaultUserError("authenticated account id is unavailable")
        return value

    async def status(self) -> dict[str, Any]:
        remote = await self.identity.status()
        local = self.store.identity
        here = getattr(self, "identity_already_here", None)
        if local is None and here is not None and await here(remote):
            local = self.store.identity
        fingerprint = local.fingerprint if local else None
        return {
            "fingerprint": fingerprint, "remote": remote, "local_identity": fingerprint,
            "custody_missing": self.local_custody_missing(),
        }

    def default_device_name(self) -> str:
        """The name a new device of this computer gets, as other devices will see it."""
        return platform_module.node() or "Servonaut"

    def local_custody_missing(self) -> bool:
        """Whether this computer held a vault identity but its key file is now gone.

        A marker is saved whenever custody here is unlocked; installs from before
        the marker are recognised by their signed vault heads, which are only
        recorded while an identity is unlocked on this computer.
        """
        if self.store.identity is not None or self.store.has_persisted_identity():
            return False
        try:
            state = self.state.load()
        except (LocalStateError, ValueError):
            return False
        marker = state.get("local_custody")
        if isinstance(marker, Mapping):
            # Without the account id the marker cannot be attributed: say nothing.
            account_id = self.auth.user_id
            return account_id is not None and marker.get("user_id") == account_id
        return bool(state.get("vault_heads") or state.get("vault_heads_v2"))

    def _remember_local_custody(self) -> None:
        """Record that this computer holds the unlocked identity (public ids only)."""
        local = self.store.identity
        if local is None:
            return
        self._announce_unlock(local)
        marker = {"user_id": local.user_id, "identity_id": local.identity_id, "device_id": local.device.device_id}
        try:
            self.state.update(lambda state: state.update(local_custody=marker))
        except Exception:  # noqa: BLE001 — only a hint for a later message; never block vault use
            logger.debug("Could not record local vault custody", exc_info=True)

    def _forget_local_custody(self, device_id: str) -> None:
        """The keys of *device_id* were deleted on purpose: do not report them as missing."""
        def forget(state: dict[str, Any]) -> None:
            marker = state.get("local_custody")
            if isinstance(marker, Mapping) and marker.get("device_id") == device_id:
                del state["local_custody"]

        try:
            self.state.update(forget)
        except Exception:  # noqa: BLE001 — only a hint for a later message
            logger.debug("Could not forget the local vault custody note", exc_info=True)

    def add_unlock_listener(self, listener: Callable[[], Any]) -> None:
        """Call *listener* (no arguments) each time this facade goes from locked to unlocked.

        A listener that is registered while the vault is already unlocked is
        not called for that unlock; it hears the next one.
        """
        self._unlock_listeners.append(listener)

    def _announce_unlock(self, local: Any) -> None:
        if local is self._announced_identity:
            return
        self._announced_identity = local
        for listener in list(self._unlock_listeners):
            try:
                listener()
            except Exception:  # noqa: BLE001 — a failing listener must not block vault use
                logger.debug("A vault unlock listener failed", exc_info=True)

    def add_vault_removed_listener(self, listener: Callable[[int, bool | None], Any]) -> None:
        """Call *listener* after this facade removed a personal vault.

        It gets the account id and whether the service retired the account's
        memory key; None when its answer was lost.
        """
        self._removal_listeners.append(listener)

    def forget_removed_vault(
        self, vault_id: str, user_id: int, *, memory_key_retired: bool | None = None,
        keep_records: bool = False,
    ) -> None:
        """Drop what this process and computer remember of a personal vault that is gone.

        *memory_key_retired* is the service's word; None when its answer was lost.
        With *keep_records* the stored ones stay, to be dropped at a later start.
        """
        if not keep_records:
            self.state.forget_vault(vault_id)
        for key in [key for key in self._key_names if key[0] == vault_id]:
            del self._key_names[key]
        for name, reference in list(self._secret_references.items()):
            if reference.get("vault_id") == vault_id:
                del self._secret_references[name]
        self.binding_reads.forget_all()
        self._binding_generation += 1
        for listener in list(self._removal_listeners):
            try:
                listener(user_id, memory_key_retired)
            except Exception:  # noqa: BLE001 — the vault is gone whatever a listener does
                logger.warning("A listener for a removed vault failed", exc_info=True)

    async def start_over_review(
        self, vault_id: str, *, servers: Sequence[Mapping[str, Any]] = (),
    ) -> StartOverReview:
        """What removing the unopenable personal vault *vault_id* would take.

        It removes nothing. A removal whose answer was lost is settled first and
        raises ``EarlierRemovalFinished`` when it did happen.
        """
        return await StartOverFlow(self).review(vault_id, servers)

    async def start_over(self, confirmation: StartOverConfirmation) -> StartOverResult:
        """Remove the personal vault the person reviewed and confirmed."""
        return await StartOverFlow(self).start(confirmation)

    def start_over_unsettled(self) -> bool:
        """Whether this computer notes a removal that got no answer; asks the service nothing."""
        held = self.store.identity
        note = None if held is None else self.state.start_over_note(held.user_id)
        return note is not None and not seen_gone_in_this_run(note)

    async def start_over_owes_finishing(self) -> bool:
        """Whether an earlier removal has still to be finished on this computer; changes nothing."""
        return await StartOverFlow(self).owes_finishing()

    async def finish_pending_start_over(self) -> StartOverResult | None:
        """Finish on this computer a removal whose answer never arrived; None when there is nothing to do."""
        return await StartOverFlow(self).finish_pending()

    async def create_vault_after_start_over(self, result: StartOverResult) -> StartOverResult:
        """Create the new vault for a removal an earlier run sent; see :class:`StartOverResult`."""
        return await StartOverFlow(self).add_new_vault(result)

    async def personal_vault_row(self) -> dict[str, Any] | None:
        """The list row of the user's own personal vault, open or not; None when there is none."""
        for row in await self.list_vaults():
            if row.get("kind") == "personal" and self.items.is_own_personal_vault(row):
                return dict(row)
        return None

    def recovery_key_unwanted(self, vault_id: str) -> bool:
        """Whether the person said on this computer that the vault stays without a recovery key."""
        return key_change_items.switched_on(self.vaults) and self.state.recovery_key_unwanted(vault_id)

    def recovery_waiting(self, vault_id: str) -> bool:
        """Whether a recovery of this vault still waits for its key change; asks the service nothing."""
        return key_change_items.switched_on(self.vaults) and self.vaults.recovery_waiting(vault_id)

    async def recovery_notice(self, vault_id: str) -> list[str]:
        """What to say before a recovery key of the newer format is typed; raises where it cannot help."""
        try:
            vault = await self.vaults.get_vault(vault_id)
        except recovery_read.STOPS:
            if self.vaults.stopped_read(vault_id) is None:
                raise  # not a read a recovery can ask about
        else:
            if isinstance(vault, Mapping) and self._opens_already(vault_id, vault):
                raise VaultUserError(_ALREADY_OPEN)
            if not _verified_newer(self.vaults, vault_id):
                return []
        return await recovery_use.notice(self.vaults, vault_id)

    def _opens_already(self, vault_id: str, vault: Mapping[str, Any]) -> bool:
        """Whether there is nothing to recover: the current key is ours and no recovery is unfinished."""
        me = getattr(getattr(self.store, "identity", None), "identity_id", None)
        if recovered_elsewhere(vault, me):  # recovered on another computer, the key change still owed
            return False
        grant = vault.get("my_grant")
        return (isinstance(grant, Mapping) and grant.get("version") is not None
                and grant.get("version") == vault.get("current_version")
                and not self.recovery_waiting(vault_id))

    async def escrow_recovery_refusal(self, vault_id: str) -> str | None:
        """Why a vault recovery key is not asked for; None when it can be tried.

        A personal vault signed by another identity than the one on this computer
        cannot be verified here. The vault is only read, never trusted: the
        recovery itself verifies it.
        """
        vault = await self.vaults.fetch_vault(vault_id)
        if needs_app_update(vault, client_switch(self.vaults)):
            raise _update_needed(vault)  # nothing here says what such a vault holds
        if self._opens_already(vault_id, vault):
            return _ALREADY_OPEN
        if vault.get("kind") != "personal" or not self.items.is_own_personal_vault(vault):
            return None
        versions = vault.get("versions")
        current = versions[-1] if isinstance(versions, list) and versions else None
        creator = current.get("creator_identity_id") if isinstance(current, Mapping) else None
        if creator == current_identity(self.store).identity_id:
            return None
        try:
            in_use = bool(recovery_key_labels(vault))
        except StartOverRefused:
            in_use = True  # a list that cannot be read is not "none"
        return PERSONAL_RECOVERY_KEY_NOT_YET if in_use else PERSONAL_HAS_NO_RECOVERY_KEY

    def device_signer(self) -> Any:
        """This device's request signer, for features that sign their own service calls."""
        if self.store.identity is None:
            raise VaultUserError(_missing_identity_reason(self.store))
        return self.store.signer()

    async def has_remote_identity(self) -> bool:
        """Whether the account has a vault identity at the service (on any device)."""
        remote = await self.identity.status()
        return isinstance(remote, Mapping) and isinstance(remote.get("identity"), Mapping)

    async def verify_recovery_key(self, recovery_key: str) -> bool:
        """Whether *recovery_key* opens the service's recovery copy of this device's identity.

        Read-only: nothing is written anywhere.  A key that is not even well
        formed raises a user error that says how it is wrong; a well-formed
        key that belongs to another identity or was replaced gives False.
        """
        local = self.store.identity
        if local is None:
            raise VaultUserError(_missing_identity_reason(self.store))
        _check_recovery_key(recovery_key)
        wrap = await self.identity.fetch_recovery_wrap()
        try:
            blob = base64.b64decode(str(wrap["blob"]), validate=True)
            plain = crypto.open_wrap(
                crypto.recovery_kek(crypto.parse_recovery_key(recovery_key), local.identity_id), blob,
                crypto.wrap_aad("recovery", local.identity_id, local.user_id, local.fingerprint_raw),
            )
        except crypto.IntegrityError:
            return False
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultStateError("the recovery copy at the service could not be read") from exc
        try:
            signing_seed, encryption_secret = crypto.decode_bundle(plain)
        except ValueError as exc:
            raise VaultStateError("the recovery copy at the service could not be read") from exc
        recovered = crypto.identity_fingerprint(
            crypto.public_from_seed(signing_seed), crypto.x25519_public(encryption_secret),
        )
        return hmac.compare_digest(recovered, local.fingerprint_raw)

    @property
    def poll_interval_seconds(self) -> int:
        value = self.config.vault.poll_after_seconds
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise VaultStateError("vault poll interval must be a positive integer")
        return value

    @property
    def agent_key_ttl_seconds(self) -> int:
        value = self.config.vault.agent_key_ttl_seconds
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise VaultStateError("vault agent key TTL must be a positive integer")
        return value

    @property
    def name_lookup_seconds(self) -> float:
        """How long a question may wait for the names it would show."""
        return float(self.config.vault.name_lookup_seconds)

    def approval_poll_delay(self, attempt: int) -> float:
        """Return the configured 2→10-style exponential backoff for device UI."""
        if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0:
            raise ValueError("approval poll attempt must be a non-negative integer")
        initial = self.config.vault.approval_poll_initial_seconds
        maximum = self.config.vault.approval_poll_max_seconds
        if (
            isinstance(initial, bool) or not isinstance(initial, (int, float)) or initial <= 0
            or isinstance(maximum, bool) or not isinstance(maximum, (int, float)) or maximum < initial
            or not math.isfinite(maximum)
        ):
            raise VaultStateError("vault approval polling configuration is invalid")
        # A wait can last for hours: stop doubling at the maximum, a float can't
        # hold the power of two of a large attempt number.
        if attempt >= math.ceil(math.log2(maximum) - math.log2(initial)):
            return float(maximum)
        return min(math.ldexp(float(initial), attempt), float(maximum))

    def set_device_pending_callback(
        self, callback: Callable[[Mapping[str, Any]], Any] | None,
    ) -> None:
        """Install a UI notification hook fed only by a REST-reread device."""
        self._device_pending_callback = callback

    def set_enrollment_requested_callback(
        self, callback: Callable[[Mapping[str, Any]], Any] | None,
    ) -> None:
        """Install the hook told about a waiting SSH CA job, re-read over REST.

        The job itself never runs from the event: carrying it out changes the
        host's sshd configuration and needs the user's typed confirmation.
        """
        self._enrollment_requested_callback = callback

    def drain_device_pending_events(self) -> list[dict[str, Any]]:
        """Return verified pending-device notifications accumulated from event hints."""
        events, self._device_pending_events = self._device_pending_events, []
        return [dict(event) for event in events]

    def _queue_device_pending_event(self, device: Mapping[str, Any]) -> None:
        device_id = device.get("device_id")
        if not isinstance(device_id, str):
            return
        if any(row.get("device_id") == device_id for row in self._device_pending_events):
            return
        self._device_pending_events.append(dict(device))

    async def check_own_keys(self, *, after_command: bool = False) -> OwnKeysResult:
        """Compare and, if due, publish our newer keys; only for an unlocked identity.  Never raises."""
        if self.new_computer is not None:
            await self.new_computer.confirm_owed(retry=not after_command)
        return await self.own_keys.check()

    async def discover(self) -> bool:
        """Feature-detect vault support without masking authentication failures."""
        try:
            response = await self.identity.status()
        except APIError as exc:
            if exc.status == 404 or (exc.status == 503 and exc.code == "feature_disabled"):
                self.has_existing_identity = False
                return False
            raise
        self.has_existing_identity = bool(
            isinstance(response, Mapping) and isinstance(response.get("identity"), Mapping)
        )
        settings = response.get("settings") if isinstance(response, Mapping) else None
        if isinstance(settings, Mapping):
            for field in ("poll_after_seconds", "agent_key_ttl_seconds"):
                value = settings.get(field)
                if value is None:
                    continue
                if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                    raise VaultStateError(f"vault {field} must be a positive integer")
                setattr(self.config.vault, field, value)
        return True

    async def handle_event(self, event: Mapping[str, Any]) -> None:
        """Treat relay events as hints and re-read verified REST state."""
        event_type = event.get("type")
        data = event.get("data")
        if not isinstance(event_type, str) or not isinstance(data, Mapping):
            raise ValueError("vault event has an invalid shape")
        try:
            await self._refresh_for_hint(event_type, data)
        except NoLocalIdentityError:
            # Every refresh is a signed request: a computer without an unlocked
            # identity (one that is recovering, say) has nothing to refresh.
            return

    async def _refresh_for_hint(self, event_type: str, data: Mapping[str, Any]) -> None:
        if event_type == "ssh_ca.krl_updated":
            team = data.get("team_slug")
            if isinstance(team, str):
                hosts = await self.ca_hosts(team=team)
                drifted = [
                    row["server_id"] for row in hosts["hosts"]
                    if row.get("krl_drift") is True and row.get("status") == "enrolled"
                ]
                if drifted:
                    await self.ca_deliver_krl(team=team, servers=drifted)
            return
        if event_type == "ssh_ca.enrollment_requested":
            notice = await self._waiting_enrollments_notice(data)
            if notice is None:
                return
            if self._enrollment_requested_callback is None:
                logger.info("%s", notice["message"])
            else:
                result = self._enrollment_requested_callback(notice)
                if hasattr(result, "__await__"):
                    await result
            # Only a notice that reached the user stops later hints from repeating it.
            self._announced_enrollments.setdefault(notice["team"], set()).update(
                job["enrollment_id"] for job in notice["jobs"]
            )
            return
        if event_type == "vault.device_pending":
            device_id = data.get("device_id")
            if not isinstance(device_id, str):
                return
            devices = await self.list_devices()  # the reset's own device is nobody's to approve
            device = next(
                (row for row in devices if row.get("device_id") == device_id and row.get("status") == "pending"),
                None,
            )
            if device is None:
                return
            verified = dict(device)
            if self._device_pending_callback is None:
                self._queue_device_pending_event(verified)
            else:
                try:
                    result = self._device_pending_callback(verified)
                    if hasattr(result, "__await__"):
                        await result
                except Exception:
                    self._queue_device_pending_event(verified)
                    raise
            return
        vault_id = data.get("vault_id")
        if not isinstance(vault_id, str):
            return
        try:
            vault = await self.vaults.get_vault(vault_id)
        except VaultIdentityApprovalNeeded as exc:
            # Nothing is approved from a hint; say once that this vault waits.
            background.log_blocked_vault(vault_id, unfinished=isinstance(exc, VaultRecoveryUnfinished))
            return
        except Exception as exc:
            closed = await self._closed_reason(vault_id) if _may_be_closed_vault(exc) else None
            if closed is None:
                raise
            logger.info("A vault could not be read (%s)", loggable_failure(exc))
            background.log_closed_vault(vault_id, str(closed))
            return
        # Rotation/exposure/enrolment events intentionally only refresh verified
        # state.  They never initiate SSH mutations or consume user consent.
        if event_type == "vault.rotation_required" or (
                event_type == "vault.recipient_pending" and self.config.vault.auto_grant is True):
            try:
                background.log_blocked_vaults(await self.process_grants(vault_id=vault_id, interactive=False))
            except VaultNoAccessError:
                background.log_no_access(vault_id)
        elif event_type in {"vault.rotated", "vault.grant_received", "vault.exposure_opened"}:
            _ = vault

    async def setup(
        self, *, device_name: str | None, platform: str | None,
        recovery_confirmation: Callable[[str], bool | Awaitable[bool]],
    ) -> dict[str, Any]:
        self._apply_key_store_setting()
        await self.refuse_other_account_keys()
        if self.store.identity is not None:
            raise VaultUserError("this computer is already set up; `servonaut vault status` shows how it stands")
        # A new facade starts locked. Never replace that ciphertext based on a
        # remote preflight: another device can create the remote identity
        # between requests, while this file remains the user's only custody.
        if self.store.has_persisted_identity():
            try:
                self.store.load()
            except (IdentityStoreError, crypto.VaultCryptoError) as exc:
                raise VaultUserError(IDENTITY_EXISTS) from exc
            raise VaultUserError(IDENTITY_EXISTS)
        remote = await self.identity.status()
        if isinstance(remote, Mapping) and isinstance(remote.get("identity"), Mapping):
            raise VaultUserError("a vault identity already exists; add this device instead")
        user_id = await self._user_id()
        local = self.store.create(identity_id=str(uuid.uuid4()), user_id=user_id)
        try:
            recovery = crypto.format_recovery_key(secrets.token_bytes(32))
            confirmed = await self._confirmed(recovery_confirmation, recovery)
        except BaseException:
            # Cancelled or failed before anything was saved: forget the generated
            # identity, or every later setup in this session is refused.
            self.store.wipe()
            raise
        if not confirmed:
            self.store.wipe()
            raise VaultRecoveryNotConfirmed("recovery key was not confirmed")
        # Persist before the remote mutation so a successful enrolment cannot
        # leave the only device without durable encrypted custody.
        try:
            self.store.save_new(local)
        except BaseException:
            # For example no keyring yet: nothing was enrolled, so start clean.
            self.store.wipe()
            raise
        try:
            enrolled = await self.identity.enroll(
                recovery_key=recovery, device_name=device_name or self.default_device_name(),
                platform=platform or device_platform(), client="cli",
            )
        except APIError as exc:
            if exc.code != "identity_exists":
                await self._discard_unenrolled(local)
                raise
            # The status preflight can race another first-device enrolment.
            # This store contains only the local identity generated above, so
            # discard it rather than obstructing the real identity's device-add flow.
            self.store.wipe()
            raise VaultUserError(
                "a vault identity was created on another device; add this device instead"
            ) from exc
        except Exception:
            await self._discard_unenrolled(local)
            raise
        self._remember_local_custody()
        return enrolled

    async def _discard_unenrolled(self, local: Any) -> None:
        """Drop saved custody once the service shows it never received this identity.

        An enrolment error can arrive after the service stored the identity, so
        custody stays unless a fresh status read proves the enrolment did not
        happen; otherwise the next setup would refuse forever.
        """
        try:
            remote = await self.identity.status()
        except Exception:
            return
        identity = remote.get("identity") if isinstance(remote, Mapping) else None
        if isinstance(identity, Mapping) and identity.get("identity_id") == local.identity_id:
            return
        self.store.wipe()

    async def confirm_identity(self) -> dict[str, Any]:
        if self.store.identity is None:
            raise VaultUserError(_missing_identity_reason(self.store))
        return await self.identity.confirm_identity()

    async def list_devices(self) -> list[dict[str, Any]]:
        devices = await self.identity.list_devices()
        if not any(isinstance(row, Mapping) and row.get("status") == "pending" for row in devices):
            return devices
        try:  # the device list names no reset; only a waiting device can belong to one
            status = await self.identity.status()
        except Exception as exc:  # noqa: BLE001 - the list is shown as the service gave it
            logger.debug("Could not ask whether a reset is waiting: %s", type(exc).__name__)
            return devices
        return with_reset_device(devices, status)

    async def revoke_device(self, *, device_id: str, reason: str) -> dict[str, Any]:
        """Report a device; a failure says whether it is still trusted (:class:`DeviceReportError`).

        Sending the same report again is harmless, so that is always the next step.
        """
        local = self.store.identity
        own = local is not None and local.device.device_id == device_id
        try:
            result = await self.identity.revoke_device(device_id, reason=reason)
        except APIError as exc:
            if own and exc.code == "device_not_active":
                return await self._report_from_removed_device(device_id, reason, exc)
            if exc.status == 404:
                raise
            unsure = exc.status >= 500 and exc.code != "feature_disabled"
            raise DeviceReportError(device_id, reason, exc, outcome="unknown" if unsure else "refused") from exc
        except Exception as exc:
            if not is_transport_failure(exc):
                raise
            raise DeviceReportError(device_id, reason, exc, outcome="unknown") from exc
        if reason == "retired":
            return result
        return await self._with_reset_advice(result)

    async def _report_from_removed_device(self, device_id: str, reason: str, cause: APIError) -> dict[str, Any]:
        """This computer can no longer sign: an earlier answer was lost, or it was removed for another reason.

        A stored ``lost`` or ``compromised`` shows in the identity; without that
        mark the stronger report did not arrive.
        """
        answer = {"device_id": device_id, "report": "stored"}
        if reason == "retired":
            return answer
        answer = await self._with_reset_advice(answer)
        if answer.get("identity_reset_recommended") is not True:
            raise DeviceReportError(device_id, reason, cause, outcome="removed") from cause
        return answer

    async def _with_reset_advice(self, result: Mapping[str, Any]) -> dict[str, Any]:
        """Whether the identity needs a reset, read after the report: a repeated answer does not say."""
        answer = {key: value for key, value in result.items() if key != "identity_reset_recommended"}
        try:
            status = await self.identity.status()
            answer["identity_reset_recommended"] = status["identity"]["trust_status"] == "compromised"
        except Exception as exc:  # the report is stored; a yes in its own answer still counts
            if result.get("identity_reset_recommended") is True:
                answer["identity_reset_recommended"] = True
            logger.debug("Could not read the identity after a device report: %s", loggable_failure(exc))
        return answer

    async def recover(
        self, *, recovery_key: str, device_name: str | None, platform: str | None,
    ) -> dict[str, Any]:
        """Restore an identity bundle into a freshly registered local device."""
        self._recovering = True
        try:
            recovered = await self._recover(recovery_key=recovery_key, device_name=device_name, platform=platform)
        finally:
            self._recovering = False
        pending, held = self._pending_identity_reset, self.store.identity
        if pending is not None and held is not None and held.identity_id == pending.replacement.identity_id:
            self._drop_waiting_reset()  # recovered into the reset's own identity: nothing left to wait for
        await self.retire_unused_device()
        return recovered

    async def _recover(
        self, *, recovery_key: str, device_name: str | None, platform: str | None,
    ) -> dict[str, Any]:
        self._apply_key_store_setting()
        await self.refuse_other_account_keys()
        # A mistyped key is refused here, before a device is registered for it.
        _check_recovery_key(recovery_key)
        if await self.identity_already_here():
            held = self.store.identity
            return {"already_here": True, "device": {"device_id": held.device.device_id},
                    "fingerprint": held.fingerprint}
        if self.new_computer is not None and await self.new_computer.can_recover():
            try:
                return await self.new_computer.recover(
                    recovery_key=recovery_key, name=device_name or self.default_device_name(),
                    platform=platform_value(platform or device_platform()), client="cli")
            except (RecoveryKeyMismatchError, APIError) as exc:
                self._explain_recovery(exc)
                raise
        user_id = await self._user_id()
        self.store.check_can_keep_key(user_id)
        self.identity.begin_pending_device()
        try:
            registered = await self.identity.register_pending_device(
                user_id=user_id,
                name=device_name or self.default_device_name(),
                platform=platform or device_platform(),
                client="cli",
            )
            remote_identity = registered.get("identity")
            if not isinstance(remote_identity, dict):
                raise VaultStateError("pending-device registration did not return an identity")
            recovery_wrap = await self.identity.fetch_recovery_wrap()
            result = await self.identity.activate_with_recovery(
                recovery_key=recovery_key,
                recovery_wrap=recovery_wrap,
                identity=remote_identity,
            )
        except BaseException as exc:
            # A wrong key or a failed request must not leave a device waiting at the
            # service, nor its keys in memory, for every attempt.
            await self.cancel_pending_device()
            self._explain_recovery(exc)
            raise
        self._remember_local_custody()
        local = self.store.identity
        return {"device": result.get("device", result), "fingerprint": local.fingerprint if local else None}

    @staticmethod
    def _explain_recovery(exc: BaseException) -> None:
        """Say what a person can do about a refused recovery; else leave *exc*."""
        if isinstance(exc, RecoveryKeyMismatchError):
            raise VaultUserError(RECOVERY_KEY_NOT_THIS_IDENTITY) from exc
        if isinstance(exc, APIError) and exc.code == "mfa_required":
            raise VaultUserError(recovery_needs_second_factor(exc.details)) from exc

    #: The approver's side of the newer format; see :class:`.device_approver.Approver`.
    approver: Approver | None = None
    _shown_safety_number: str | None = None
    #: A registration of the newer format; see :class:`.device_flow2.NewComputer`.
    new_computer: NewComputer | None = None

    async def add_device(
        self, *, device_name: str | None, platform: str | None,
    ) -> dict[str, Any]:
        """Register a fresh device and return its server-bounded approval state.

        The caller retains only the returned public identity and deadline. The
        new device keys stay in this process until approval succeeds or a
        terminal response destroys them.
        """
        self._apply_key_store_setting()
        await self.refuse_other_account_keys()
        started = None if self.new_computer is None else await self.new_computer.add(
            name=device_name or self.default_device_name(),
            platform=platform_value(platform or device_platform()), client="cli",
        )
        if started is not None:
            self._approval_deadline(started["expires_at"])
            return started
        user_id = await self._user_id()
        self.store.check_can_keep_key(user_id)
        pending = self.identity.begin_pending_device()
        self._shown_safety_number = None
        try:
            registered = await self.identity.register_pending_device(
                user_id=user_id,
                name=device_name or self.default_device_name(),
                platform=platform or device_platform(),
                client="cli",
            )
            identity = registered.get("identity") if isinstance(registered, Mapping) else None
            approval = registered.get("approval") if isinstance(registered, Mapping) else None
            if not isinstance(identity, dict) or not isinstance(approval, Mapping):
                raise VaultStateError("pending-device registration response is malformed")
            expires_at = approval.get("expires_at")
            self._approval_deadline(expires_at)
            # An install without the newer library may only be addable with the recovery key.
            if switch_of(self.api).ready and registered.get("approval_possible") is not True:
                raise DeviceRefused("approval_unavailable")
            return {
                "device_id": pending.device.device_id,
                "expires_at": expires_at,
                "identity": identity,
                "state": approval.get("state"),
            }
        except BaseException:
            await self.cancel_pending_device()
            raise

    async def poll_pending_device(
        self, *, identity: Mapping[str, Any], expires_at: str,
    ) -> dict[str, Any]:
        """Read one bounded new-device approval state and reveal its SAS once.

        A service that cannot be reached leaves the request waiting
        (``unreachable``) until its time limit; any other failure ends it.
        """
        deadline = self._approval_deadline(expires_at)
        if self.new_computer is not None and self.new_computer.active:
            return await self.new_computer.poll(identity=identity)
        try:
            approval = await self.identity.pending_approval_status()
            state = approval.get("state")
            if state == "challenged":
                safety_number = self.identity.pending_sas(approval, identity=dict(identity))
                self._shown_safety_number = safety_number
                revealed = await self.identity.reveal_pending_nonce(approval)
                return {"state": revealed.get("state", "revealed"), "safety_number": safety_number}
            if state in {"pending", "revealed"}:
                return self._with_safety_number({"state": state})
            if state == "approved":
                return {"state": state, "approval": approval}
            self.identity.discard_pending_device()
            raise VaultStateError("pending device approval ended unexpectedly")
        except Exception as exc:
            waiting = is_transport_failure(exc) or (
                isinstance(exc, APIError) and (exc.status == 429 or exc.status >= 500)
            )
            if not waiting:
                self.identity.discard_pending_device()
                raise
            asked = retry_after_seconds(exc)
            if asked is not None:
                left = (deadline - datetime_module.datetime.now(datetime_module.timezone.utc)).total_seconds()
                asked = min(asked, max(0.0, left))
            return self._with_safety_number({"state": "unreachable", "retry_after": asked})

    def _with_safety_number(self, answer: dict[str, Any]) -> dict[str, Any]:
        """Add the number already worked out, for a reveal whose answer got lost."""
        if self._shown_safety_number:
            answer["safety_number"] = self._shown_safety_number
        return answer

    @property
    def approves_once(self) -> bool:
        """Whether a new computer's request can be challenged only once: the newer approval."""
        return self.approver is not None and self.approver.active

    @property
    def asks_about_pins(self) -> bool:
        """Whether finishing may hand entries to the person to decide."""
        return self.new_computer is not None and self.new_computer.active

    @property
    def computer_keys_saved(self) -> str | None:
        """"added" or "owed" once the keys of the computer being added are stored."""
        return None if self.new_computer is None else self.new_computer.saved_state

    async def finish_pending_device(
        self, *, approval: Mapping[str, Any], identity: Mapping[str, Any], resolve: Any = None,
    ) -> dict[str, Any]:
        """Verify and persist the approved bundle returned by polling."""
        if self.new_computer is not None and self.new_computer.active:
            added = await self.new_computer.finish(approval=approval, resolve=resolve)
            await self.retire_unused_device()
            return added
        try:
            local = self.identity.finish_pending_approval(approval=dict(approval), identity=dict(identity))
        except Exception as exc:
            # Keys that could not be saved leave a device that opens nothing.
            await self.cancel_pending_device()
            if isinstance(exc, OSError):
                raise VaultUserError(
                    f"this computer's vault keys could not be saved: {exc.strerror or type(exc).__name__}"
                ) from exc
            raise
        self._remember_local_custody()
        await self.retire_unused_device()
        return {"device_id": local.device.device_id, "fingerprint": local.fingerprint}

    async def cancel_pending_device(self, *, remove_saved: bool = False) -> None:
        """Stop waiting for approval: withdraw this computer's request and destroy its keys.

        Withdrawing keeps approvers from seeing a device that will never come;
        when the service cannot be reached the keys are destroyed anyway and the
        request expires on its own.  Keys already stored stay unless the person
        stopped (*remove_saved*).
        """
        try:
            if self.new_computer is not None:
                await self.new_computer.cancel(remove_saved=remove_saved)
            await self.identity.withdraw_pending_device()
        except Exception:  # noqa: BLE001 — the keys are gone either way
            logger.debug("Could not withdraw the pending vault device", exc_info=True)

    async def approve_device(
        self, *, device_id: str, confirmation: Callable[[str], bool | Awaitable[bool]],
    ) -> dict[str, Any]:
        """Pin a pending device before the one terminal SAS comparison.

        The approver nonce stays local: the server never echoes it back to the
        approving device, so the SAS is computed from the value this call sent.
        """
        if self.approver is not None and self.approver.active:
            return await self.approver.approve(
                device_id, revealed=self._approval_after_reveal,
                confirm=lambda code: self._confirmed(confirmation, code))
        pin = await self.identity.pin_approval(device_id)
        approver_nonce = secrets.token_bytes(32)
        await self.identity.challenge_approval(pin, approver_nonce=approver_nonce)
        approval = await self._approval_after_reveal(device_id)
        try:
            safety_number = self._approval_safety_number(pin, approval, approver_nonce)
        except Exception:
            await self.identity.reject_device(device_id, reason="sas_mismatch")
            raise
        if not await self._confirmed(confirmation, safety_number):
            await self.identity.reject_device(device_id, reason="sas_mismatch")
            raise VaultDeviceRejected(NOT_CONFIRMED_CODE)
        return await self.identity.approve_pinned_device(
            pin, approval, approver_nonce=approver_nonce, confirmed_sas=safety_number,
        )

    async def rotate_recovery_key(
        self, *, recovery_confirmation: Callable[[str], bool | Awaitable[bool]] | None = None,
    ) -> dict[str, Any]:
        recovery_key = crypto.format_recovery_key(secrets.token_bytes(32))
        if recovery_confirmation is not None and not await self._confirmed(recovery_confirmation, recovery_key):
            raise VaultUserError("recovery key was not confirmed")
        result = await self.identity.replace_recovery_wrap(recovery_key=recovery_key)
        return {"recovery_key": recovery_key, "recovery_wrap": result}

    @property
    def identity_reset_waiting(self) -> bool:
        """Whether this process holds the keys of a reset that waits for its e-mail."""
        return self._pending_identity_reset is not None

    async def retire_unused_device(self) -> None:
        """Retire the device of a reset whose keys were never saved here; quiet, never raises."""
        local = self.store.identity
        try:
            if local is None or self.state.reset_device_note(local.user_id) is None:
                return
        except Exception as exc:  # noqa: BLE001 - the computer works without this
            logger.debug("Could not read the note of an identity reset: %s", loggable_failure(exc))
            return
        account = await self._account_of_keys()
        if account is not None and await reset_device.retire(self.state, self.identity, local, account):
            self.retired_unused_device = True

    async def identity_already_here(self, remote: Any = None) -> bool:
        """Use the keys on this computer if they are the account's identity on an active device.

        Another window or command may have saved them.  False where that cannot
        be told; never raises.
        """
        try:
            if not self.store.has_persisted_identity():
                return False
            remote = await self.identity.status() if remote is None else remote
            identity_id, device_id = self.store.stored_ids()
            named, devices = remote.get("identity"), remote.get("devices")
            if not isinstance(named, Mapping) or named.get("identity_id") != identity_id or not any(
                    isinstance(row, Mapping) and row.get("device_id") == device_id and row.get("status") == "active"
                    for row in devices or ()):
                return False
            if not self.unlock_existing_identity():
                return False
            return named.get("fingerprint") in (None, self.store.identity.fingerprint)
        except Exception as exc:  # noqa: BLE001 - a normal recovery says what is wrong
            logger.debug("Could not tell whether the identity is here: %s", loggable_failure(exc))
            return False

    def reset_asked_here(self, remote: Any) -> bool:
        """Whether the waiting reset that a status names is the one noted on this computer."""
        try:
            reset = pending_reset(remote)
            identity = reset.get("identity") if reset is not None else None
            if not isinstance(identity, Mapping) or self.auth.user_id is None:
                return False
            notes = self.state.reset_device_notes(int(self.auth.user_id))
            return any(note["identity_id"] == identity.get("identity_id") for note in notes)
        except Exception as exc:  # noqa: BLE001 - then it is named as anybody's
            logger.debug("Could not read the note of an identity reset: %s", loggable_failure(exc))
            return False

    async def reset_identity(
        self, *, reason: str, recovery_confirmation: Callable[[str], bool | Awaitable[bool]] | None = None,
    ) -> dict[str, Any]:
        """Create a replacement only after its recovery key has been recorded."""
        if self._pending_identity_reset is not None or self._reset_requesting:
            raise VaultUserError(RESET_ALREADY_WAITS)
        self._reset_requesting = True
        try:
            return await self._request_reset(reason, recovery_confirmation)
        finally:
            self._reset_requesting = False

    async def _request_reset(
        self, reason: str, recovery_confirmation: Callable[[str], bool | Awaitable[bool]] | None,
    ) -> dict[str, Any]:
        await self.refuse_other_account_keys()
        user_id = await self._user_id()
        replacement = self.store.generate_identity(identity_id=str(uuid.uuid4()), user_id=user_id)
        try:
            recovery_key = crypto.format_recovery_key(secrets.token_bytes(32))
            if recovery_confirmation is not None and not await self._confirmed(recovery_confirmation, recovery_key):
                raise VaultUserError("recovery key was not confirmed")
            # Noted before the request: its answer may be lost, or the app closed meanwhile.
            earlier = self._note_reset_device(user_id, replacement)
            try:
                result = await self.identity.request_reset(
                    replacement=replacement,
                    recovery_key=recovery_key,
                    reason=reason,
                    device_name=self.default_device_name(),
                    platform=device_platform(),
                    client="cli",
                )
            except APIError as exc:
                if 400 <= exc.status < 500 and exc.status != 408:  # refused: nothing was made
                    self._restore_reset_note(user_id, earlier)
                raise
            expires_at = result.get("expires_at") if isinstance(result, Mapping) else None
            self._reset_deadline(expires_at)
            self._pending_identity_reset = PendingIdentityReset(replacement, expires_at)
            self._note_reset_device(user_id, replacement, answered=True)
            return {
                "reset": result, "replacement_fingerprint": replacement.fingerprint,
                "recovery_key": recovery_key, "expires_at": expires_at,
            }
        except Exception:
            self.identity.discard_reset_replacement(replacement)
            raise

    def _note_reset_device(self, user_id: int, replacement: Any, *, answered: bool = False) -> Any:
        """Note the replacement's ids; returns the notes that stood before."""
        earlier = None
        try:
            earlier = self.state.reset_device_notes(user_id)
            self.state.set_reset_device_note(
                user_id, replacement.identity_id, replacement.device.device_id, unanswered=not answered)
        except Exception as exc:  # noqa: BLE001 - a note never stops a reset
            logger.warning("Could not note the device of an identity reset: %s", loggable_failure(exc))
        return earlier

    def _restore_reset_note(self, user_id: int, earlier: Any) -> None:
        try:
            if earlier is not None:  # as they were; None where they could not be read
                self.state.set_reset_device_notes(user_id, earlier)
        except Exception as exc:  # noqa: BLE001 - a later load drops it
            logger.debug("Could not restore the note of an identity reset: %s", loggable_failure(exc))

    def _clear_reset_note(self, user_id: int, identity_id: str) -> None:
        """Drop the note of the reset that made *identity_id*, and no newer one."""
        try:
            self.state.clear_reset_device_note(user_id, identity_id)
        except Exception as exc:  # noqa: BLE001 - a later load drops it
            logger.debug("Could not drop the note of an identity reset: %s", loggable_failure(exc))

    async def poll_reset_identity(self) -> dict[str, Any]:
        """Reread reset state and install replacement custody only on confirmation.

        A failure that says nothing about the reset is raised and the keys are
        kept, to be asked again.
        """
        pending = self._pending_identity_reset
        if pending is None:
            raise VaultStateError("no local identity reset is awaiting confirmation")
        replacement = pending.replacement
        try:
            status = await self.identity.status()
            answer = self._reset_answer(pending, status)
        except Exception:
            if not self._reset_expired(pending.expires_at):
                raise
            # A computer that slept may not have its network yet, and the e-mail may be confirmed.
            pending.unread += 1
            if pending.unread < reset_wait.UNREAD_AFTER:
                raise
            answer = reset_wait.EXPIRED_UNREAD
        else:
            pending.unread = 0
        if self._pending_identity_reset is not pending:  # signed out or recovered meanwhile
            return {"state": reset_wait.DROPPED}
        if answer == "pending_reset":
            pending.unusable = 0
        if answer == "confirmed" and not self._recovering:  # a recovery under way saves its own keys
            return await self._finish_reset(pending, status)
        if answer in (reset_wait.OVER, reset_wait.EXPIRED_UNREAD):
            self._drop_waiting_reset()
            if answer == reset_wait.OVER:
                self._clear_reset_note(replacement.user_id, replacement.identity_id)
            return {"state": answer}
        return {"state": "pending_reset", "expires_at": pending.expires_at}

    def _reset_answer(self, pending: PendingIdentityReset, status: Any) -> str:
        """What a status that was read says about the waiting reset; raises where it says nothing."""
        if not isinstance(status, Mapping):
            raise VaultStateError("the identity status is not readable")
        own = getattr(pending.replacement, "identity_id", None)
        remote = status.get("pending_reset")
        if isinstance(remote, Mapping):
            named = remote.get("identity")
            if isinstance(named, Mapping) and named.get("identity_id") not in (None, own):
                return reset_wait.OVER  # another reset waits now
            # The service decides: while it lists the reset, it waits, whatever this computer's clock says.
            pending.expires_at = remote.get("expires_at", pending.expires_at)
            return "pending_reset"
        identity = status.get("identity")
        if not isinstance(identity, Mapping):
            raise VaultStateError("the identity status names no identity")
        if identity.get("identity_id") in (None, own):
            return "confirmed"  # verified against the replacement before it is saved
        return reset_wait.OVER

    async def _finish_reset(self, pending: PendingIdentityReset, status: Mapping[str, Any]) -> dict[str, Any]:
        replacement = pending.replacement
        try:
            local = self.identity.finish_confirmed_reset(replacement=replacement, status=status)
        except ResetDeviceGoneError:
            self._drop_waiting_reset()
            self._clear_reset_note(replacement.user_id, replacement.identity_id)
            return {"state": reset_wait.DEVICE_GONE}
        except Exception as exc:
            pending.unusable += 1
            if pending.unusable < reset_wait.UNUSABLE_AFTER:
                raise
            self._drop_waiting_reset()  # the note stays: Recover retires the reset's device
            if isinstance(exc, IdentityProtocolError):
                return {"state": reset_wait.NOT_VERIFIED}
            if isinstance(exc, OSError):  # the system's reason, not the class of the failure
                exc = VaultUserError(exc.strerror or type(exc).__name__)
            return {"state": reset_wait.NOT_SAVED, "error": exc}
        if local is None:  # another process, or a recovery, saved this identity first
            self._drop_waiting_reset()
            try:
                self.store.load()
            except Exception as exc:  # noqa: BLE001 - the next load says what is wrong
                logger.debug("Could not read the saved identity: %s", loggable_failure(exc))
            await self.retire_unused_device()
            return {"state": "saved_already"}
        # Saved now: the replacement must never be discarded from here on.
        self._pending_identity_reset = None
        self._remember_local_custody()
        self._clear_reset_note(local.user_id, local.identity_id)
        return {"state": "confirmed", "fingerprint": local.fingerprint, "device_id": local.device.device_id}

    def abandon_identity_reset(self) -> None:
        """Forget the keys of a waiting reset (sign-out); the note stays with its account."""
        self._drop_waiting_reset()

    def _drop_waiting_reset(self) -> None:
        pending, self._pending_identity_reset = self._pending_identity_reset, None
        if pending is not None:
            self.identity.discard_reset_replacement(pending.replacement)

    async def create_vault(self, *, team: str | None, name: str | None, grant_policy: str) -> dict[str, Any]:
        if team is None:
            return await self.vaults.create_personal(name or "Personal")
        team_id = await self._team_id(team)
        return await self.vaults.create_team(team, team_id, name or "Team vault", grant_policy=grant_policy)

    def owed_key_changes(self) -> list[str]:
        """The vaults whose key still has to be changed after a recovery key was removed here."""
        user_id = self.auth.user_id
        if not self.vaults._switch.ready or user_id is None:
            return []
        return self.state.removal_note_vaults(int(user_id))

    def refused_removals(self) -> list[tuple[str, str, str]]:
        """Recovery keys whose removal was refused here: vault, key and the day."""
        return [
            (vault_id, escrow_id, day)
            for vault_id in self.state.refused_removal_vaults()
            for escrow_id, day in sorted(self.state.refused_recovery_removals(vault_id).items())]

    def kept_removals(self) -> list[tuple[str, str, str]]:
        """Recovery keys that were removed here and then kept: vault, key and the day."""
        return [
            (vault_id, escrow_id, day)
            for vault_id in self.state.vaults_with_kept_removals()
            for escrow_id, day in sorted(self.state.recovery_keys_kept_after_removal(vault_id).items())]

    async def list_vaults(self) -> list[dict[str, Any]]:
        return await self.vaults.list_vaults()

    async def add_holder_names(self, vaults: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """*vaults* with the roster added where an explanation has to name members.

        List rows carry no roster. The names are only shown, so the single vault
        is read without verification; without it the member stays unnamed.
        """
        rows = [dict(vault) for vault in vaults]
        for row in rows:
            if not needs_holder_names(row):
                continue
            try:
                row["roster"] = (await self.vaults.fetch_vault(str(row.get("vault_id")))).get("roster")
            except Exception as exc:  # noqa: BLE001 - a name is a courtesy
                logger.info("Could not read who holds a vault key (%s)", loggable_failure(exc))
        return rows

    async def resolve_vault_id(self, reference: str) -> str:
        """The id of the vault *reference* names: its id, or its name as `vault list` shows it.

        An exact name wins over a case-insensitive one; a name shared by several
        vaults is refused rather than guessed.
        """
        try:
            uuid.UUID(reference)
        except (ValueError, AttributeError, TypeError):
            pass
        else:
            return reference
        vaults = await self.list_vaults()
        matches = [vault for vault in vaults if vault.get("name") == reference]
        if not matches:
            folded = reference.casefold()
            matches = [vault for vault in vaults if str(vault.get("name") or "").casefold() == folded]
        if not matches:
            raise VaultUserError(
                "no vault you can read has that name; `servonaut vault list` shows your vaults and their ids"
            )
        if len(matches) > 1:
            raise VaultUserError("several vaults have that name; pass the vault id from `servonaut vault list`")
        return str(matches[0]["vault_id"])

    def can_create_personal_vault(self) -> bool:
        """Whether this account's plan includes a personal vault."""
        has_feature = getattr(self.auth, "has_feature", None)
        return bool(callable(has_feature) and has_feature("personal_vault"))

    async def reset_impact(self, reason: str | None = None) -> ResetImpact:
        """What an identity reset would lose; never raises."""
        return await reset_impact.assess(self, reason)

    async def _account_of_keys(self) -> int | None:
        """The signed-in account, to set beside the key file's; ``None`` when it cannot be told."""
        try:
            return await self._user_id()
        except Exception as exc:  # noqa: BLE001 - "not known" is an answer, never a failed status
            logger.debug("Could not tell the signed-in account (%s)", type(exc).__name__)
            return None

    async def keys_belong_to_another_account(self) -> bool:
        """Whether the key file here names another account than the one signed in.

        ``False`` when either cannot be told: saving keys checks the file again.
        """
        owner = _key_file_owner(self)
        if owner is None:
            return False
        account = await self._account_of_keys()
        return type(account) is int and owner != account

    async def refuse_other_account_keys(self) -> None:
        """Stop before anything is asked or sent that would end in replacing another account's keys."""
        if await self.keys_belong_to_another_account():
            raise VaultUserError(keys_of_another_account(home_relative(self.store.path)))

    async def next_step(self, status: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """What this user should do next with their vault (fixed text, safe to show)."""
        if status is None:
            status = await self.status()
        step = onboarding.identity_step(status)
        if step is not None and step.code == "confirm_reset":
            remote = status.get("remote")
            asked_here = getattr(self, "reset_asked_here", None)
            if asked_here is not None and asked_here(remote):
                step = onboarding.reset_asked_here(pending_reset(remote))
        owner = _key_file_owner(self)
        account = await self._account_of_keys() if owner is not None else None
        if type(account) is int and owner != account:
            return onboarding.keys_other_account(home_relative(self.store.path)).to_dict()
        if step is onboarding.RESET_IDENTITY:
            step = onboarding.before_reset(step, await self.reset_impact())
        without_keys = (onboarding.ADD_DEVICE, onboarding.RECOVER_DEVICE, onboarding.RECOVER_ONLY)
        no_keys = step in without_keys or (step is not None and step.code == "confirm_reset")
        if no_keys and self.store.has_persisted_identity():
            # The keys are here. Only this account's own keys get the way out of a lost key.
            step = onboarding.KEYS_LOCKED if owner is not None and owner == account else onboarding.KEYS_UNKNOWN
        if step is None:
            retire = getattr(self, "retire_unused_device", None)  # tried again with each look at the vault
            if retire is not None:
                await retire()
            try:
                vaults = await self.list_vaults()
            except APIError as exc:
                if exc.code != "device_not_active":
                    raise
                return onboarding.REMOVED_DEVICE.to_dict()
            step = onboarding.vault_step(
                await self.add_holder_names(vaults), status=status,
                can_create_personal=self.can_create_personal_vault(), switch=client_switch(self.vaults),
            )
        return step.to_dict()

    async def creatable_vaults(self, vaults: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Vaults this user may create now: a personal one, and one per team they run.

        The service allows one personal vault per account and one vault per team,
        so targets that already have a vault are left out.
        """
        options: list[dict[str, Any]] = []
        if self.can_create_personal_vault() and not any(row.get("kind") == "personal" for row in vaults):
            options.append({"team": None, "label": "Personal vault"})
        teams_with_vault = {
            team.get("slug") for row in vaults
            if row.get("kind") == "team" and isinstance(team := row.get("team"), Mapping)
        }
        for team in await self.teams.list_teams():
            slug = team.get("slug") if isinstance(team, Mapping) else None
            if not isinstance(slug, str) or slug in teams_with_vault or team.get("role") not in {"owner", "admin"}:
                continue
            team_name = str(team.get("name") or slug)
            options.append({"team": slug, "label": f"Team vault for {team_name}", "team_name": team_name})
        return options

    async def get_vault(self, *, vault_id: str) -> dict[str, Any]:
        return await self.vaults.get_vault(vault_id)

    async def _closed_reason(self, vault_id: str) -> PersonalVaultUnopenable | None:
        """Why *vault_id* cannot be used, when it is the user's own closed personal vault.

        Asked only after something failed; when the list cannot be read, the
        first failure is what gets reported.
        """
        try:
            for row in await self.list_vaults():
                if row.get("vault_id") == vault_id and is_closed_personal(row, client_switch(self.vaults)):
                    return self._closed_personal(row)
        except Exception as exc:  # noqa: BLE001 - only a better explanation
            logger.debug("Could not read why a vault failed (%s)", loggable_failure(exc))
        return None

    @contextlib.asynccontextmanager
    async def _explaining_closed(self, vault_id: str) -> AsyncIterator[None]:
        """Turn what a closed personal vault produces into the sentence the pickers show.

        Every other failure, a rollback alarm included, is passed on as it is.
        """
        try:
            yield
        except Exception as exc:
            closed = await self._closed_reason(vault_id) if _may_be_closed_vault(exc) else None
            if closed is None:
                raise
            raise closed from exc

    async def list_items(self, *, vault_id: str, include_deleted: bool = False) -> dict[str, Any]:
        async with self._explaining_closed(vault_id):
            return await self._all_items(vault_id, include_deleted)

    async def _all_items(self, vault_id: str, include_deleted: bool) -> dict[str, Any]:
        cursor: str | None = None
        seen: set[str] = set()
        data: list[dict[str, Any]] = []
        while True:
            page = await self.items.list_items(
                vault_id, cursor=cursor, include_deleted=include_deleted,
            )
            rows = page.get("data", [])
            if not isinstance(rows, list):
                raise VaultStateError("vault item list has an invalid response shape")
            data.extend(dict(row) for row in rows if isinstance(row, Mapping))
            meta = page.get("meta", {})
            next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
            if next_cursor is None:
                return {"data": data, "meta": {"next_cursor": None}}
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                raise VaultStateError("vault item list cursor is invalid")
            seen.add(next_cursor)
            cursor = next_cursor

    async def vault_choices(
        self, *, team: str | None = None,
    ) -> list[dict[str, str]]:
        """Vaults this user can read, as ``{"vault_id", "label"}`` for a picker.

        Each also has the ``name`` and ``team_name`` its label is made of.

        With *team*, only that team's vault. Without it (a server of the
        user's own), the personal vault first, then team vaults unless
        ``own_server_key_refusal`` excludes them.
        """
        choices: list[tuple[int, dict[str, str]]] = []
        closed: PersonalVaultUnopenable | None = None
        newer: VaultUserError | None = None
        for vault in await self.list_vaults():
            vault_id = vault.get("vault_id")
            owner = vault.get("team") if isinstance(vault.get("team"), Mapping) else {}
            if isinstance(vault_id, str) and needs_app_update(vault, client_switch(self.vaults)):
                if team is None or owner.get("slug") == team:
                    newer = newer or (self._closed_personal(vault) if vault.get("kind") == "personal"
                                      else _update_needed(vault))
                continue
            if isinstance(vault_id, str) and is_closed_personal(vault, client_switch(self.vaults)):
                closed = closed or (self._closed_personal(vault) if team is None else None)
                continue
            if not isinstance(vault_id, str) or vault.get("my_grant") is None:
                continue
            if team is not None and owner.get("slug") != team:
                continue
            personal = vault.get("kind") == "personal"
            if personal:
                try:
                    await self._check_personal_row(vault)
                except VaultIdentityMissingError:
                    raise
                except (VaultUserError, *_PERSONAL_ROW_FAULTS):
                    # It is left out; the other vaults are still offered.
                    logger.info("A vault listed as personal was not offered: it could not be verified as yours")
                    continue
            if (
                team is None
                and not personal
                and self.own_server_key_refusal(vault) is not None
            ):
                continue
            team_label = owner.get("name") or owner.get("slug") or "?"
            where = "your personal vault" if personal else f"team {team_label}"
            label = f"{terminal_safe(vault.get('name') or 'Vault')} ({terminal_safe(where)})"
            choices.append((0 if personal else 1, {
                "vault_id": vault_id, "label": label, "kind": "personal" if personal else "team",
                "name": str(vault.get("name") or ""), "team_name": "" if personal else str(team_label),
            }))
        if not choices and (newer or closed) is not None:
            raise newer or closed
        return [choice for _, choice in sorted(choices, key=lambda pair: (pair[0], pair[1]["label"]))]

    async def _check_personal_row(self, row: Mapping[str, Any]) -> None:
        """Raise why a row listed as personal is not a vault this user can use; one vault read at most.

        Whether it is theirs is decided by the verified vault's scope and
        owner. Their own closed vault is refused without reading it.
        """
        closed = self._closed_personal(row) if needs_app_update(row, client_switch(self.vaults)) or is_closed_personal(row, client_switch(self.vaults)) else None
        if closed is not None:
            raise closed
        vault = await self.vaults.get_vault(str(row.get("vault_id")))
        if not self.items.is_own_personal_vault(vault):
            raise VaultUserError("the vault listed as personal is not your personal vault")

    def _closed_personal(self, row: Mapping[str, Any]) -> PersonalVaultUnopenable | None:
        """The refusal for this user's own closed personal vault, with the sentence that explains it."""
        if not self.items.is_own_personal_vault(row):
            return None
        if needs_app_update(row, client_switch(self.vaults)):
            return PersonalVaultNeedsUpdate()
        code = onboarding.closed_personal_code(row, client_switch(self.vaults))
        return PersonalVaultUnopenable(code, onboarding.problem_step(code, row).message)

    async def own_personal_vault_id(self, vaults: Sequence[Any]) -> str | None:
        """The user's personal vault among list rows; None when no row is listed as personal.

        When rows are listed as personal and none of them is it, the first
        row's reason is raised.
        """
        first_fault: Exception | None = None
        for row in vaults:
            if not isinstance(row, Mapping) or row.get("kind") != "personal":
                continue
            try:
                await self._check_personal_row(row)
            except VaultIdentityMissingError:
                raise
            except (VaultUserError, *_PERSONAL_ROW_FAULTS) as exc:
                first_fault = first_fault or exc
                continue
            return str(row["vault_id"])
        if first_fault is not None:
            raise first_fault
        return None

    async def refuse_closed_vault(self, vault_id: str) -> None:
        """Raise what the pickers say when *vault_id* is the user's own closed personal vault."""
        closed = await self._closed_reason(vault_id)
        if closed is not None:
            raise closed

    async def others_can_read(self, vault_id: str) -> bool:
        """Whether people other than the user can read the vault; True when that cannot be checked."""
        try:
            vault = await self.vaults.get_vault(vault_id)
            # A vault of a newer format is refused next; no remark comes before that.
            return not needs_app_update(vault, client_switch(self.vaults)) and not is_personal_scope(vault)
        except Exception as exc:  # a note about who can read must never stop an import
            logger.debug("Could not check who can read the vault: %s", type(exc).__name__)
            return True

    async def waits_for_update(self, vault_id: str) -> bool:
        """Whether the vault is in a newer format; False when that cannot be checked."""
        try:
            return needs_app_update(await self.vaults.get_vault(vault_id), client_switch(self.vaults))
        except Exception as exc:  # the action that follows says what is wrong
            logger.debug("Could not check the vault's format: %s", type(exc).__name__)
            return False

    async def ssh_key_choices(
        self, *, vault_id: str, name_limit: int | None = _NAMED_KEY_CHOICES,
        listing: Mapping[str, Any] | None = None,
        include_break_glass: bool = False,
    ) -> list[dict[str, Any]]:
        """SSH keys in *vault_id*, as ``{"item_id", "label", "name", "fingerprint"}``.

        The service only knows each key's fingerprint; its name is inside the
        encrypted item, so up to *name_limit* keys (``None``: all of them) are
        decrypted locally for their names and nothing else is kept. Names are
        cached per item revision, and the items are fetched a few at a time.
        ``name`` is ``None`` for a key whose name is unknown or unverified.
        A caller that already listed the vault passes it as *listing*.
        """
        if listing is None:
            listing = await self.list_items(vault_id=vault_id)
        allowed_types = {"ssh_key", "break_glass"} if include_break_glass else {"ssh_key"}
        rows = [
            row for row in listing["data"]
            if row.get("type") in allowed_types and not row.get("deleted") and isinstance(row.get("item_id"), str)
        ]
        limit = len(rows) if name_limit is None else name_limit
        named = rows[:limit]
        missing = [row for row in named if self._key_name_cache_key(vault_id, row) not in self._key_names]
        unverified: set[tuple[str, str, Any]] = set()
        if missing:
            async with self._explaining_closed(vault_id):
                vault = await self.vaults.get_vault(vault_id)
            gate = asyncio.Semaphore(_KEY_NAME_FETCHES)

            async def fetch(row: Mapping[str, Any]) -> tuple[Mapping[str, Any], Any]:
                async with gate:
                    try:
                        return row, await self.items.get_item(vault_id, row["item_id"])
                    except Exception:  # unreachable now: shown by fingerprint, tried again next time
                        logger.info("Could not fetch an SSH key for the picker")
                        return row, None

            # Decryption stays on this task, one item at a time: it records each
            # item's revision in the local state file. A verification failure is
            # shown now but not cached: it can clear, e.g. once a vault grant arrives.
            for row, item in await asyncio.gather(*(fetch(row) for row in missing)):
                if item is not None:
                    # Each item is verified and decrypted here; let the UI draw in between.
                    await asyncio.sleep(0)
                    name = self._ssh_key_name(vault, item)
                    key = self._key_name_cache_key(vault_id, row)
                    if name is _UNVERIFIED_KEY:
                        unverified.add(key)
                    else:
                        self._key_names[key] = name
        choices = []
        for index, row in enumerate(rows):
            fingerprint = str(row.get("public_fingerprint") or "")
            key = self._key_name_cache_key(vault_id, row)
            name = None if index >= limit else (_UNVERIFIED_KEY if key in unverified else self._key_names.get(key))
            if name is _UNVERIFIED_KEY:
                label = f"{fingerprint or row['item_id']} (could not be verified)"
            elif name:
                # A name identifies the key, so its fingerprint is shortened to keep one line.
                short = fingerprint if len(fingerprint) <= 24 else fingerprint[:19] + "…"
                display_name = name if len(name) <= _KEY_LABEL_NAME_MAX else name[:_KEY_LABEL_NAME_MAX] + "…"
                label = f"{display_name} · {short}"
            else:
                label = fingerprint or row["item_id"]
            choices.append({
                "item_id": row["item_id"], "label": terminal_safe(label),
                "name": name if isinstance(name, str) else None, "fingerprint": fingerprint,
            })
        return sorted(choices, key=lambda choice: choice["label"].lower())

    @staticmethod
    def _key_name_cache_key(vault_id: str, row: Mapping[str, Any]) -> tuple[str, str, Any]:
        return vault_id, str(row["item_id"]), row.get("revision")

    def _ssh_key_name(self, vault: Any, item: Mapping[str, Any]) -> Any:
        """The key's name from its decrypted item, ``None``, or ``_UNVERIFIED_KEY``."""
        try:
            payload = self.items.read_item(vault, item)
        except Exception:  # a signature, trust or rollback failure: say so instead of hiding it
            logger.info("An SSH key for the picker could not be verified")
            return _UNVERIFIED_KEY
        name = payload.get("name") if isinstance(payload, Mapping) else None
        if isinstance(payload, dict):
            payload.clear()  # drop the decrypted key material as soon as the name is out
        return terminal_safe(name) if isinstance(name, str) and name else None

    async def team_choices(self) -> list[dict[str, str]]:
        """Teams this user belongs to, as ``{"slug", "label", "name"}`` for a picker."""
        choices = []
        for team in await self.teams.list_teams():
            slug = team.get("slug") if isinstance(team, Mapping) else None
            if isinstance(slug, str) and slug:
                name = terminal_safe(team.get("name") or slug)
                label = name if name == slug else f"{name} ({slug})"
                choices.append({"slug": slug, "label": label, "name": name})
        return sorted(choices, key=lambda choice: choice["label"].lower())

    async def shared_server_choices(self, *, team: str) -> list[dict[str, str]]:
        """A team's shared servers, as ``{"server_id", "label", "name"}`` for a picker."""
        choices = []
        for server in await self.teams.list_shared_servers(team):
            raw_id = server.get("id") if isinstance(server, Mapping) else None
            if isinstance(raw_id, bool) or not isinstance(raw_id, (str, int)) or raw_id == "":
                continue
            server_id = str(raw_id)
            host = server.get("hostname") or server.get("host")
            name = terminal_safe(server.get("name") or server_id)
            label = f"{name} ({terminal_safe(host)})" if host else name
            choices.append({"server_id": server_id, "label": label, "name": name})
        return sorted(choices, key=lambda choice: choice["label"].lower())

    async def show_item(self, *, vault_id: str, item_id: str, reveal: bool) -> dict[str, Any]:
        item = await self.items.get_item(vault_id, item_id)
        if reveal and item.get("type") in APP_KEY_TYPES:
            raise VaultUserError(APP_KEY_NOT_SHOWN)
        if not reveal:
            return {key: value for key, value in item.items() if key not in {"ciphertext", "nonce", "content_signature", "wrapped_item_key", "wrap_signature"}}
        vault = await self.vaults.get_vault(vault_id)
        plaintext = self.items.read_item(vault, item)
        if item.get("type") == "secret":
            self._cache_verified_secret_item(vault_id, item_id, plaintext)
        return {"metadata": item, "plaintext": plaintext}

    async def _ssh_key_record(
        self, vault_id: str, item_id: str, *, allow_break_glass: bool = False,
    ) -> dict[str, Any]:
        item = await self.items.get_item(vault_id, item_id)
        item_type = item.get("type")
        if item_type == "break_glass":
            if not allow_break_glass:
                raise VaultUserError(
                    "only SSH key items are accepted by default; pass --break-glass to delete an emergency break-glass key"
                )
            vault = await self.vaults.get_vault(vault_id)
            if vault.get("kind") != "team" or vault.get("my_role") not in {"owner", "admin"}:
                raise VaultUserError("only a team owner or admin can delete a break-glass key")
        elif item_type != "ssh_key":
            raise VaultUserError("only SSH key items can be renamed or deleted")
        if item.get("deleted") or item.get("deleted_at"):
            raise VaultUserError("this vault key has already been deleted")
        return item

    async def get_ssh_public_key(self, *, vault_id: str, item_id: str) -> dict[str, str]:
        """Return only the verified name, fingerprint and OpenSSH public key of an SSH key item."""
        item = await self._ssh_key_record(vault_id, item_id)
        vault = await self.vaults.get_vault(vault_id)
        payload = self.items.read_item(vault, item)
        try:
            raw_pub = payload.get("public_key")
            if not isinstance(raw_pub, str) or not raw_pub.strip():
                raise VaultUserError("this vault SSH key has no public key")
            public_key = raw_pub.strip()
            if "\n" in public_key or "\r" in public_key:
                raise VaultStateError("vault SSH public key must be a single line")
            parts = public_key.split()
            if len(parts) < 2 or "-cert-" in parts[0]:
                raise VaultStateError("vault SSH public key is invalid")
            try:
                from cryptography.hazmat.primitives.serialization import load_ssh_public_key

                load_ssh_public_key(f"{parts[0]} {parts[1]}".encode("ascii"))
            except Exception as exc:
                raise VaultStateError("vault SSH public key is invalid") from exc
            comment = terminal_safe(" ".join(parts[2:])) if len(parts) > 2 else ""
            safe_public_key = (
                f"{parts[0]} {parts[1]} {comment}" if comment else f"{parts[0]} {parts[1]}"
            )
            try:
                actual_fp = crypto.ssh_public_fingerprint(safe_public_key)
            except crypto.VaultCryptoError as exc:
                raise VaultStateError("vault SSH public key is invalid") from exc
            item_fp = item.get("public_fingerprint")
            payload_fp = payload.get("public_fingerprint")
            expected_fp = item_fp if isinstance(item_fp, str) and item_fp else None
            if not expected_fp:
                raise VaultStateError("vault SSH key item has no fingerprint")
            if payload_fp is not None and payload_fp != expected_fp:
                raise VaultStateError("vault SSH public key fingerprint does not match payload")
            if actual_fp != expected_fp:
                raise VaultStateError("vault SSH public key fingerprint does not match item metadata")
            return {
                "item_id": item_id,
                "name": clean_item_name(payload["name"]),
                "public_key": safe_public_key,
                "fingerprint": actual_fp,
            }
        finally:
            payload.clear()

    async def rename_ssh_key(self, *, vault_id: str, item_id: str, name: str) -> dict[str, Any]:
        """Rename a verified SSH key without overwriting a concurrent change."""
        try:
            cleaned = clean_item_name(name)
        except ValueError as exc:
            raise VaultUserError("a vault key name must contain 1 to 200 characters") from exc
        item = await self._ssh_key_record(vault_id, item_id)
        revision = _positive_int(item.get("revision"), "item.revision")
        vault = await self.vaults.get_vault(vault_id)
        payload = self.items.read_item(vault, item)
        try:
            if payload.get("name") != cleaned:
                payload["name"] = cleaned
                updated = await self.items.write_item(
                    vault_id, item_id, "ssh_key", payload,
                    expected_revision=revision, retry_stale_once=False,
                )
                revision = updated["revision"]
            return {"item_id": item_id, "name": cleaned, "revision": revision}
        finally:
            payload.clear()

    @staticmethod
    def own_server_key_refusal(vault: Mapping[str, Any]) -> str | None:
        """Why a key of *vault* cannot be bound to the user's own servers; None when it can.

        A team vault qualifies only when the service announces the capability
        and the user owns or administers it. A missing capability means an
        older service. No version is ever checked.
        """
        if vault.get("kind") == "personal":
            return None
        raw = vault.get("capabilities")
        caps = frozenset(c for c in raw if isinstance(c, str)) if isinstance(raw, list) else frozenset()
        if _CAP_OWN_SERVER_TEAM_KEYS not in caps:
            return OWN_SERVER_PERSONAL_VAULT_ONLY
        if vault.get("my_role") not in {"owner", "admin"}:
            return OWN_SERVER_VAULT_NOT_MANAGED
        return None

    async def own_server_key_refusal_for(self, *, vault_id: str) -> str | None:
        """:meth:`own_server_key_refusal` on a fresh read of the vault; a failed read raises."""
        return self.own_server_key_refusal(await self.vaults.get_vault(vault_id))

    async def _key_checks(self, vault_id: str, *, fail_closed: bool = False) -> _KeyChecks:
        """The vault's optional service features; a missing field means an older service.

        A failed vault read falls back to the per-server checks, unless
        *fail_closed* (a delete): then the user is asked to try again.
        """
        try:
            vault = await self.vaults.get_vault(vault_id)
        except Exception as exc:  # noqa: BLE001 - reviews still work with the per-server checks
            logger.warning(
                "Could not read the vault's capabilities (%s); %s", loggable_failure(exc),
                "refusing the delete" if fail_closed else "using the per-server key checks",
            )
            if fail_closed:
                # A service refusal keeps its reason (rate limit, sign-in); callers map it for the user.
                if isinstance(exc, APIError):
                    raise
                raise VaultUserError(VAULT_UNREADABLE) from exc
            return _KeyChecks(False, False, False)
        raw = vault.get("capabilities")
        caps = frozenset(c for c in raw if isinstance(c, str)) if isinstance(raw, list) else frozenset()
        refuses_bound = _CAP_DELETE_REFUSES_BOUND in caps
        return _KeyChecks(
            usage_endpoint=_CAP_ITEM_USAGE in caps,
            refuses_bound=refuses_bound,
            # The confirmation must come from the service's usage object, which knows other members' servers.
            can_unbind=(
                refuses_bound and _CAP_ITEM_USAGE in caps and vault.get("my_role") in {"owner", "admin"}
            ),
        )

    async def key_checks_read_own_servers(self, *, vault_id: str) -> bool:
        """Whether reviewing or deleting this vault's keys reads the user's own servers."""
        checks = await self._key_checks(vault_id)
        return not checks.usage_endpoint

    async def ssh_key_usage(
        self, *, vault_id: str, item_id: str, servers: Sequence[Mapping[str, Any]],
        allow_break_glass: bool = False,
    ) -> dict[str, Any]:
        """Team bindings and this computer's own servers using a vault SSH key."""
        item = await self._ssh_key_record(vault_id, item_id, allow_break_glass=allow_break_glass)
        checks = await self._key_checks(vault_id)
        if checks.usage_endpoint:
            usage = _lookup(await self._service_usages(vault_id, [item_id], servers), item_id)
            if usage is None:
                raise VaultUserError(KEY_USAGE_MISSING)
        else:
            usage = await self._ssh_key_usage(vault_id, item_id, item, servers)
        return {
            **usage, "can_unbind": checks.can_unbind,
            "type": str(item.get("type") or "ssh_key"),
            "name": await self._ssh_key_display_name(vault_id, item),
            "fingerprint": terminal_safe(item.get("public_fingerprint") or ""),
        }

    async def _ssh_key_display_name(self, vault_id: str, item: Mapping[str, Any]) -> str | None:
        try:
            vault = await self.vaults.get_vault(vault_id)
            payload = self.items.read_item(vault, item)
        except Exception:  # unavailable or unverified names are shown by fingerprint
            return None
        try:
            name = payload.get("name")
            return terminal_safe(name) if isinstance(name, str) else None
        finally:
            payload.clear()

    async def _own_binding_states(
        self, servers: Sequence[Mapping[str, Any]], *, fresh: bool = False,
    ) -> list[tuple[str, str, list[str], Any]]:
        """Each of the user's own servers' saved binding, read once: ``(state, name, target, binding)``.

        *state* is ``"skipped"`` (no addressable target, it cannot be bound),
        ``"unchecked"`` (the read failed) or ``"read"``. *fresh* skips
        answers remembered from a recent read.

        Raises:
            BindingReadsPaused: the service refused the reads (rate limit or
                sign-in); the other servers were not read either.
        """
        own = [server for server in servers if is_personal_server(server)]
        gate = asyncio.Semaphore(_KEY_USAGE_FETCHES)

        async def read(server: Mapping[str, Any]) -> tuple[str, str, list[str], Any]:
            name = terminal_safe(server.get("name") or server.get("id") or "Unnamed server")
            try:
                provider, target_id = instance_target(server)
            except ValidationError:
                # Unsupported route IDs cannot be bound; omit them from checked reads.
                return "skipped", name, [], None
            target = [provider, str(server.get("account") or ""), target_id]
            async with gate:
                try:
                    binding = await self.personal_binding(server, fresh=fresh)
                except BindingReadsPaused as exc:
                    # Reads queued behind this one fail at once, without a request.
                    return "paused", name, target, exc
                except Exception:  # an unavailable binding must prevent deletion
                    return "unchecked", name, target, None
            return "read", name, target, binding

        states = list(await asyncio.gather(*(read(server) for server in own)))
        paused = next((exc for state, _, _, exc in states if state == "paused"), None)
        if paused is not None:
            raise paused
        return states

    @staticmethod
    def _usage_from(
        vault_id: str, item_id: str, item: Mapping[str, Any],
        states: Sequence[tuple[str, str, list[str], Any]],
    ) -> dict[str, Any]:
        """Key *item_id*'s usage, from the binding reads of :meth:`_own_binding_states`."""
        results = []
        for state, name, target, binding in states:
            if state == "read":
                used = bool(binding) and binding.get("vault_item_id") == item_id and binding.get("vault_id") == vault_id
                state = "own_servers" if used else "unused"
            results.append((state, name, target))
        return {
            "team_servers": [terminal_safe(row.get("name") or row.get("server_id") or "Unnamed server")
                             for row in item.get("bound_server_ids", [])],
            "team_server_ids": [str(row.get("server_id") or "") for row in item.get("bound_server_ids", [])],
            "own_targets": [target for state, _, target in results if state == "own_servers"],
            "own_servers": [name for state, name, _ in results if state == "own_servers"],
            "unchecked": [name for state, name, _ in results if state == "unchecked"],
            "unchecked_targets": [target for state, _, target in results if state == "unchecked"],
            "checked": sum(state in {"own_servers", "unused"} for state, _, _ in results),
            "other_members": {"members": 0, "servers": 0},
        }

    @staticmethod
    def _usage_from_service(usage: Any, servers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """The same shape as :meth:`_usage_from`, from a usage object of the service."""
        if not isinstance(usage, Mapping):
            raise VaultStateError("vault key usage has an invalid response shape")
        names: dict[tuple[str, str], str] = {}
        for server in servers:
            if not is_personal_server(server):
                continue
            try:
                names[instance_target(server)] = terminal_safe(server.get("name") or server.get("id") or "Unnamed server")
            except ValidationError:
                continue

        def rows(key: str) -> list[Mapping[str, Any]]:
            value = usage.get(key)
            return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []

        own, own_targets = [], []
        for row in rows("own_instances"):
            provider, instance_id = str(row.get("provider") or ""), str(row.get("instance_id") or "")
            own_targets.append([provider, instance_id])
            own.append(names.get((provider, instance_id)) or terminal_safe(f"{provider} {instance_id}"))
        others = usage.get("other_members")
        others = others if isinstance(others, Mapping) else {}

        def count(key: str) -> int:
            value = others.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

        return {
            "team_servers": [terminal_safe(row.get("name") or row.get("server_id") or "Unnamed server")
                             for row in rows("team_servers")],
            "team_server_ids": [str(row.get("server_id") or "") for row in rows("team_servers")],
            "own_targets": own_targets,
            "own_servers": own,
            "unchecked": [],
            "unchecked_targets": [],
            "checked": 0,
            "other_members": {"members": count("members"), "servers": count("servers")},
        }

    async def _service_usages(
        self, vault_id: str, item_ids: Sequence[str], servers: Sequence[Mapping[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """Usage of the keys from the service, one request per batch; keys it omits have no entry."""
        unique = list(dict.fromkeys(item_ids))
        usages: dict[str, dict[str, Any]] = {}
        for start in range(0, len(unique), _USAGE_BATCH):
            response = await self.items.items_usage(vault_id, unique[start:start + _USAGE_BATCH])
            data = response.get("data") if isinstance(response, Mapping) else None
            if not isinstance(data, list) or not all(
                isinstance(row, Mapping) and isinstance(row.get("item_id"), str) for row in data
            ):
                raise VaultStateError("vault key usage has an invalid response shape")
            for row in data:
                usages[row["item_id"]] = self._usage_from_service(row, servers)
        return usages

    async def _ssh_key_usage(
        self, vault_id: str, item_id: str, item: Mapping[str, Any],
        servers: Sequence[Mapping[str, Any]], *, fresh: bool = False,
    ) -> dict[str, Any]:
        return self._usage_from(vault_id, item_id, item, await self._own_binding_states(servers, fresh=fresh))

    async def ssh_keys_usage_overview(
        self, *, vault_id: str, items: Sequence[Mapping[str, Any]], servers: Sequence[Mapping[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """Where the listed SSH keys are used, from item rows the caller already holds, for a picker.

        Unlike :meth:`ssh_keys_usage` this reads no item and no vault name per
        key: one usage request per batch when the service offers it, else each
        own server's binding once (remembered reads are reused). A key the
        service omits has no entry. Deleting still reviews each chosen key
        with :meth:`ssh_keys_usage`.

        Raises:
            BindingReadsPaused: the service refused the binding reads.
            Exception: any failed read; the caller treats usage as unknown.
        """
        checks = await self._key_checks(vault_id)
        rows = [(row["item_id"], row) for row in items if isinstance(row.get("item_id"), str)]
        if not rows:
            return {}
        if checks.usage_endpoint:
            found = await self._service_usages(vault_id, [item_id for item_id, _ in rows], servers)
            return {item_id: usage for item_id, _ in rows if (usage := _lookup(found, item_id)) is not None}
        states = await self._own_binding_states(servers)
        return {item_id: self._usage_from(vault_id, item_id, row, states) for item_id, row in rows}

    async def ssh_keys_usage(
        self, *, vault_id: str, item_ids: Sequence[str], servers: Sequence[Mapping[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """:meth:`ssh_key_usage` of several keys, each own server's binding read once for all of them.

        A key that cannot be read gets ``{"error": <reason>}`` instead.
        """
        checks = await self._key_checks(vault_id)
        service_usage: dict[str, dict[str, Any]] | None = None
        states: list[tuple[str, str, list[str], Any]] = []
        if checks.usage_endpoint:
            service_usage = await self._service_usages(vault_id, list(item_ids), servers)
        else:
            states = await self._own_binding_states(servers)
        usages: dict[str, dict[str, Any]] = {}
        for item_id in item_ids:
            try:
                item = await self._ssh_key_record(vault_id, item_id)
                if service_usage is not None:
                    usage = _lookup(service_usage, item_id)
                    if usage is None:
                        raise VaultUserError(KEY_USAGE_MISSING)
                else:
                    usage = self._usage_from(vault_id, item_id, item, states)
                usages[item_id] = {
                    **usage, "can_unbind": checks.can_unbind,
                    "name": await self._ssh_key_display_name(vault_id, item),
                    "fingerprint": terminal_safe(item.get("public_fingerprint") or ""),
                }
            except Exception as exc:  # noqa: BLE001 - reported on its key, the others still get theirs
                usages[item_id] = {"error": vault_failure_reason(exc)}
        return usages

    @staticmethod
    def _check_deletable(
        item_id: str, usage: Mapping[str, Any], exposures: Mapping[str, Any], *,
        allow_unchecked: bool, unchecked_targets: Sequence[Sequence[str]] | None, unbind: bool = False,
    ) -> None:
        """Refuse deleting a key in use, with open exposures, or with unreviewed unchecked servers.

        *unbind* waives only the in-use refusals: the service removes the bindings with the key.
        """
        others = usage.get("other_members") or {}
        if not unbind and (usage["team_servers"] or usage["own_servers"] or others.get("servers", 0) > 0):
            raise VaultKeyInUse.from_usage(usage)
        if unchecked_targets is not None:
            valid = all(isinstance(target, (list, tuple)) and len(target) == 3
                        and all(isinstance(value, str) for value in target) for target in unchecked_targets)
            if not valid or {tuple(target) for target in unchecked_targets} != {tuple(target) for target in usage["unchecked_targets"]}:
                raise VaultUserError("saved assignment checks changed; review the key again before deleting")
        if usage["unchecked"] and (allow_unchecked is not True or unchecked_targets is None):
            raise VaultKeyInUse.from_usage(usage)
        if any(row.get("item_id") == item_id and row.get("status", "open") == "open"
               and row.get("resolved_at") is None for row in exposures["data"]):
            raise VaultUserError("resolve or rotate its open exposures first")

    async def _delete_key_item(
        self, vault_id: str, item_id: str, revision: int, *, unbind: bool,
        checks: _KeyChecks, servers: Sequence[Mapping[str, Any]], unverified: bool = False,
    ) -> None:
        """Send the delete; the service's 409 ``item_in_use`` becomes a :class:`VaultKeyInUse`."""
        try:
            await self.items.delete_item(
                vault_id, item_id, revision, unbind=unbind, **({"unverified": True} if unverified else {}),
            )
        except APIError as exc:
            if exc.status != 409 or exc.code != "item_in_use":
                raise
            usage = self._usage_from_service(exc.details, servers) if isinstance(exc.details, Mapping) else None
            if usage is None or not (usage["team_servers"] or usage["own_servers"] or usage["other_members"]["servers"]):
                raise VaultUserError(KEY_IN_USE_ON_SERVICE) from exc
            raise VaultKeyInUse.from_usage({**usage, "can_unbind": checks.can_unbind}) from exc

    async def delete_ssh_key(
        self, *, vault_id: str, item_id: str, servers: Sequence[Mapping[str, Any]],
        allow_unchecked: bool = False, unchecked_targets: Sequence[Sequence[str]] | None = None,
        unbind: bool = False, confirmed_usage: Mapping[str, Any] | None = None,
        allow_break_glass: bool = False,
    ) -> dict[str, Any]:
        """Delete an unassigned, unexposed key, optionally acknowledging unavailable binding reads.

        *unbind* (owner or admin, on a service that supports it) deletes a key
        in use together with its bindings, but only those in *confirmed_usage*,
        the usage the user was shown: it is required with *unbind*, and the
        delete is refused when the service now reports more than that.
        """
        if unbind and confirmed_usage is None:
            raise ValueError("unbind needs the usage the user confirmed")
        item = await self._ssh_key_record(vault_id, item_id, allow_break_glass=allow_break_glass)
        checks = await self._key_checks(vault_id, fail_closed=True)
        if unbind and not checks.can_unbind:
            raise VaultUserError(UNBIND_NOT_AVAILABLE)
        # Read now, not reused: another device may have bound a server to this key since the review.
        reads_skipped = True
        if unbind:
            usage = _lookup(await self._service_usages(vault_id, [item_id], servers), item_id)
            if usage is None:
                raise VaultUserError(KEY_USAGE_MISSING)
            self._check_unbind_scope(usage, confirmed_usage)
        elif checks.refuses_bound:
            # The service refuses a key still bound anywhere and answers with its full usage (409);
            # nothing is decided here from this item's own record, which does not know other members.
            usage = {
                "team_servers": [], "own_servers": [], "unchecked": [], "unchecked_targets": [],
                "other_members": {"members": 0, "servers": 0},
            }
        elif checks.usage_endpoint:
            usage = _lookup(await self._service_usages(vault_id, [item_id], servers), item_id)
            if usage is None:
                raise VaultUserError(KEY_USAGE_MISSING)
        else:
            reads_skipped = False
            usage = await self._ssh_key_usage(vault_id, item_id, item, servers, fresh=True)
        exposures = await self.list_exposures(vault_id=vault_id)
        self._check_deletable(
            item_id, {**usage, "can_unbind": checks.can_unbind}, exposures,
            allow_unchecked=allow_unchecked,
            # Nothing was read here, so reviewed unchecked servers have nothing to compare against.
            unchecked_targets=None if reads_skipped else unchecked_targets, unbind=unbind,
        )
        await self._delete_key_item(
            vault_id, item_id, item["revision"], unbind=unbind, checks=checks, servers=servers,
        )
        if unbind:
            # Remembered binding answers may name the deleted key; a reconnect must read them again.
            self.binding_reads.forget_all()
        return {"item_id": item_id, "deleted": True}

    @staticmethod
    def _check_unbind_scope(fresh: Mapping[str, Any], confirmed: Mapping[str, Any]) -> None:
        """Refuse an unbind that would remove an assignment the user was not shown."""
        others = confirmed.get("other_members")
        shown_others = others.get("servers", 0) if isinstance(others, Mapping) else 0
        now_others = fresh["other_members"]["servers"]
        shown_teams = {str(value) for value in confirmed.get("team_server_ids") or ()}
        shown_own = {tuple(target) for target in confirmed.get("own_targets") or ()}
        now_teams = {str(value) for value in fresh.get("team_server_ids") or ()}
        now_own = {tuple(target) for target in fresh.get("own_targets") or ()}
        if not now_teams <= shown_teams or not now_own <= shown_own or now_others > shown_others:
            raise VaultUserError(KEY_ASSIGNMENTS_CHANGED)

    async def _unverified_record(
        self, vault_id: str, item_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any], str | None]:
        """As ``_read_unverified``; an item listed ahead of its vault is read once more, then named."""
        try:
            return await self._read_unverified(vault_id, item_id)
        except VaultChangedMeanwhileError as exc:
            if not exc.ahead:
                raise
        try:
            return await self._read_unverified(vault_id, item_id)
        except VaultChangedMeanwhileError as exc:
            if not exc.ahead:
                raise
            raise VaultUserError(f"Not removed: {key_change_items.ahead_of_the_vault(item_id)}") from exc

    async def _read_unverified(
        self, vault_id: str, item_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any], str | None]:
        """The vault, an item of it that this user may remove this way, and why where the item verifies.

        It does not verify here, or the next key change would stop at it or ask about it.
        """
        vault = await self.vaults.get_vault(vault_id)
        if not self.items.is_own_personal_vault(vault) and vault.get("my_role") not in {"owner", "admin"}:
            raise VaultUserError("only the vault's owner or an admin can remove an unverified item")
        item = await self.items.get_item(vault_id, item_id)
        if item.get("deleted") or item.get("deleted_at"):
            raise VaultUserError("this vault item has already been deleted")
        item_type = str(item.get("type"))
        if item_type in APP_KEY_TYPES or self.items.is_signed_app_key(vault, item_id, item):
            raise VaultUserError("Servonaut's own keys cannot be removed by hand")
        if self.items.is_older_copy(item_id, item["revision"]):
            raise VaultUserError("the service answered with an older copy; try again")
        if str(item.get("item_id")) != item_id:
            raise VaultUserError("the service answered with another item; try again")
        try:
            self.items.verify_for_rewrap(vault, item)
        except VaultItemSignerNotApproved as exc:
            why = await self._why_the_key_change_stops(vault, item)
            if why is not None:  # a reported writer, say: no approval brings that one back
                return vault, item, why
            # It waits for an approval, not for removal.
            advice = signer_advice(self.vaults, vault, item_id, item)
            raise VaultUserError(f"Not removed: {advice}") from exc
        except VaultItemNotTrustedError:
            return vault, item, None
        why = await self._why_the_key_change_stops(vault, item)
        if why is not None:
            return vault, item, why
        hint = ""
        if item_type in {"ssh_key", "break_glass"}:
            flag = " --break-glass" if item_type == "break_glass" else ""
            hint = f". Use `servonaut vault delete {item_id} --vault {vault_id}{flag}` instead"
        raise VaultUserError(f"this item can be verified on this computer, so it is not removed this way{hint}")

    async def _why_the_key_change_stops(self, vault: Mapping[str, Any], item: Mapping[str, Any]) -> str | None:
        if not newer_items.switched_on(self.vaults):
            return None
        return await key_change_items.why_it_may_go(RotationService(self.vaults, self.items), vault, item)

    async def unverified_item(self, vault_id: str, item_id: str) -> dict[str, Any]:
        """What to show before removing an item that does not verify.

        ``author`` is the name listed for the item's author; None when there is none.
        """
        vault, item, why = await self._unverified_record(vault_id, item_id)
        author = self._identity_in_vault(vault, str(item.get("author_identity_id")))
        item_type = str(item.get("type"))
        return {
            "item_id": item_id,
            "type": item_type if item_type in ITEM_TYPES else "unknown type",
            "author": None if author is None else listed_member_name(vault, author),
            **({} if why is None else {"why": why}),
        }

    async def delete_unverified_item(
        self, vault_id: str, item_id: str, unbind: bool = False,
        *, servers: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Delete an item of any type, except Servonaut's own keys, that does not verify here.

        The item is checked again now. Exposures are not consulted; the
        service's own refusal of a key in use stands.
        """
        _vault, item, _why = await self._unverified_record(vault_id, item_id)
        checks = await self._key_checks(vault_id, fail_closed=True)
        if unbind and not checks.can_unbind:
            raise VaultUserError(UNBIND_NOT_AVAILABLE)
        await self._delete_key_item(
            vault_id, item_id, item["revision"], unbind=unbind, checks=checks, servers=servers, unverified=True,
        )
        if unbind:
            # Remembered binding answers may name the deleted key; a reconnect must read them again.
            self.binding_reads.forget_all()
        return {"item_id": item_id, "deleted": True}

    async def delete_ssh_keys(
        self, *, vault_id: str, item_ids: Sequence[str], servers: Sequence[Mapping[str, Any]],
        unchecked_by_key: Mapping[str, Sequence[Sequence[str]]] | None = None,
        on_progress: Callable[[int, int, KeyDeletion], None] | None = None,
    ) -> list[KeyDeletion]:
        """Delete several keys with :meth:`delete_ssh_key`'s guards; one result each, in order, never raising.

        Each own server's binding is read once, fresh, before the pass, and
        the vault's exposures once. *unchecked_by_key* names, per key, the
        unchecked servers the user reviewed: the override applies only when
        they are exactly that key's unchecked servers now. *on_progress* gets
        ``(index, total, result)`` after each key, from 1.
        """
        ids = list(item_ids)
        approved = dict(unchecked_by_key or {})
        try:
            checks = await self._key_checks(vault_id, fail_closed=True)
            skip_reads = checks.refuses_bound or checks.usage_endpoint
            states = [] if skip_reads else await self._own_binding_states(servers, fresh=True)
            service_usage = (
                await self._service_usages(vault_id, ids, servers)
                if checks.usage_endpoint and not checks.refuses_bound else None
            )
            exposures = await self.list_exposures(vault_id=vault_id)
        except Exception as exc:  # noqa: BLE001 - nothing can be checked, so nothing is deleted
            failed = [KeyDeletion(item_id, False, exc) for item_id in ids]
            for index, result in enumerate(failed, start=1):
                if on_progress is not None:
                    on_progress(index, len(ids), result)
            return failed
        results: list[KeyDeletion] = []
        with one_run_of_removals():
            for index, item_id in enumerate(ids, start=1):
                try:
                    item = await self._ssh_key_record(vault_id, item_id)
                    targets = None if skip_reads else approved.get(item_id)
                    if service_usage is not None:
                        usage = _lookup(service_usage, item_id)
                        if usage is None:
                            raise VaultUserError(KEY_USAGE_MISSING)
                    else:
                        usage = self._usage_from(vault_id, item_id, item, states)
                    self._check_deletable(
                        item_id, {**usage, "can_unbind": checks.can_unbind}, exposures,
                        allow_unchecked=targets is not None, unchecked_targets=targets,
                    )
                    await self._delete_key_item(
                        vault_id, item_id, item["revision"], unbind=False, checks=checks, servers=servers,
                    )
                    result = KeyDeletion(item_id, True)
                except Exception as exc:  # noqa: BLE001 - reported on its key, the others go on
                    result = KeyDeletion(item_id, False, exc)
                results.append(result)
                if on_progress is not None:
                    on_progress(index, len(ids), result)
        return results

    async def process_grants(
        self, *, vault_id: str | None = None, interactive: bool = False,
        approval: Callable[[Mapping[str, Any], str, bool], Any] | None = None,
        key_change: Callable[[Any], Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Approve waiting vault identities, rotate when required and grant access, vault by vault.

        Identity approvals run for every role and with ``vault.auto_grant`` off;
        only the grants themselves need that setting.  A pin is written only when
        the callback answers exactly ``True``: no callback and the no-prompt
        callback never approve.  A vault that stays closed is reported with
        ``vault_blocked`` and nothing else is done for it.

        Without *vault_id*, a vault that fails is reported with ``vault_failed``
        and the others are still processed; see ``stops_every_vault`` for the
        failures that end the run.
        """
        if self.store.identity is None:
            return []
        rows: dict[str, dict[str, Any]] = {}
        left_out: list[dict[str, Any]] = []
        for row in [] if vault_id else await self.vaults.list_vaults():
            if not isinstance(row.get("vault_id"), str):
                continue
            if needs_app_update(row, client_switch(self.vaults)):
                left_out.append(_left_out_for_update(row))
            elif not is_closed_personal(row, client_switch(self.vaults)):
                rows[row["vault_id"]] = row

        async def no_prompt(_entry: Mapping[str, Any], _sas: str, _changed: bool) -> bool:
            return False
        selected = approval if approval is not None else (no_prompt if interactive else None)
        approvals = _ApprovalCounter(selected, key_change)
        if approvals.key_change is not None:
            approvals.key_change.name_the_vault = len(rows) > 1
        ask = approvals if selected else None
        # A rotation refused for an untrusted item signer must not stop the
        # approval step: approving that signer is how the refusal is cleared.
        blocked: dict[str, VaultRotationBlockedError] = {}
        if vault_id:
            vault = await self.vaults.fetch_vault(vault_id)
            if needs_app_update(vault, client_switch(self.vaults)):
                raise _update_needed(vault)
            runs, stopped = [await _process_vault_grants(self, vault, ask, approvals, blocked)], None
        else:
            runs, stopped = await _run_vaults(self, list(rows.values()), ask, approvals, blocked)
        if approvals.changed_approved and stopped is None:
            await _retry_blocked_rotations(
                self, runs, blocked, every_vault=not vault_id, rotating=approvals.rotating)
        for run in runs:
            # Only a refusal produced here is shown; a key in the service response is ignored.
            run.pop("rotation_blocked", None)
            run_vault_id = str((run.get("vault") or {}).get("vault_id"))
            if run_vault_id in blocked:
                run["rotation_blocked"] = str(blocked.pop(run_vault_id))
        if blocked:
            raise next(iter(blocked.values()))
        for told_vault, ids in approvals.untold:  # the last step: a run that stops marks nothing
            recovery_setup.mark_told(self.vaults, told_vault, ids)
        return runs + left_out

    def untold_key_changes(self) -> dict[str, str]:
        """What became of changes with a lost answer and was not said yet."""
        return self.vaults.take_untold_changes()

    def key_change_due_ids(self) -> list[str]:
        """Vaults whose key was taken from a reported identity and is not changed yet."""
        return self.vaults.key_change_due_ids()

    def reported_items(
        self, *, vault_id: str, rows: Sequence[Mapping[str, Any]], names: Mapping[str, Any],
    ) -> list[str]:
        """While the key change is due: the listed items last saved under the reported identity."""
        note = self.vaults.reported_grant_note(vault_id)
        return [] if note is None else saved_under(rows, str(note.get("identity_id")), names)

    async def first_recipients(self, *, vault_id: str) -> list[dict[str, Any]]:
        """Who a key change of this vault would give the key to for the first time.

        Only read: see ``RotationService.first_recipients``.
        """
        if not key_change_items.switched_on(self.vaults):
            return []
        return await self.rotation.first_recipients(await self.vaults.get_vault(vault_id))

    @_explains_closed
    async def rotate(
        self, *, vault_id: str, recovery_key: RecoveryKeyAnswer | None = None,
        ask: KeyChangeAnswer | None = None,
    ) -> dict[str, Any]:
        return await self.rotation.rotate(vault_id, recovery_key=recovery_key, ask=ask)

    @_explains_closed
    async def review_upgrade(self, *, vault_id: str) -> upgrade.Overview:
        """What upgrading the vault to the newer format would do; nothing is changed."""
        return await upgrade.review(self.rotation, vault_id, devices=self.identity.list_devices)

    @_explains_closed
    async def upgrade_vault(
        self, *, vault_id: str, confirm: upgrade.Confirm, ask: KeyChangeAnswer | None = None,
    ) -> dict[str, Any] | None:
        """Upgrade the vault if *confirm* says yes to what it is shown; ``None`` if it does not."""
        return await upgrade.upgrade(
            self.rotation, vault_id, devices=self.identity.list_devices, confirm=confirm, ask=ask)

    async def recovery_reminders(self) -> list[str]:
        """What to say about vault recovery keys after a command; nothing is asked or removed."""
        if self.store.identity is None:
            return []
        return await recovery_reminder.lines(self.vaults)

    async def recovery_key_notes(self) -> list[dict[str, str]]:
        """What :meth:`recovery_reminders` would say, as codes."""
        if self.store.identity is None:
            return []
        return await recovery_reminder.notes(self.vaults)

    def identity_exposed(self) -> bool:
        """Whether this computer knows the identity was handed to an app without the newer protection."""
        identity = self.store.identity
        if identity is None or not self.vaults._switch.ready:
            return False
        return newer_grants.is_exposed(self.vaults, identity)

    async def keep_without_recovery_key(self, *, vault_id: str) -> None:
        """Note here that this vault stays without a recovery key; see ``recovery_setup.keep_without``."""
        await recovery_setup.keep_without(self.vaults, vault_id)

    async def list_recovery_keys(self, *, vault_id: str) -> dict[str, Any]:
        try:
            return await recovery_key_admin.list_keys(self.vaults, vault_id)
        except crypto.UnknownSignerError as exc:
            # Of a personal vault after an identity reset this is known, not a fault to report.
            if await self._closed_reason(vault_id) is None:
                raise
            raise VaultUserError(RECOVERY_KEYS_NOT_CHECKABLE) from exc

    @_explains_closed
    async def remove_recovery_key(
        self, *, vault_id: str, key: str, confirm: recovery_key_admin.RemovalConfirmation,
    ) -> dict[str, Any] | None:
        return await recovery_key_admin.remove_key(
            self.vaults, vault_id, key, confirm=confirm, reset_waits=self._a_reset_waits)

    async def _a_reset_waits(self) -> bool:
        """Whether a reset of this person's identity waits for its e-mail, asked on any computer."""
        status = await self.identity.status()
        if not isinstance(status, Mapping) or "pending_reset" not in status:
            raise VaultStateError("the identity status is not readable")
        return status["pending_reset"] is not None

    async def rotate_ssh_key(
        self, *, vault_id: str, item_id: str, team: str, servers: Sequence[str],
    ) -> dict[str, Any]:
        """Rotate one bound SSH item across hosts, then close its exposures.

        A vault key the service wants rotated (usually after a member left)
        is rotated first, since the service takes no item writes until then;
        when that is not possible nothing else happens. Every target then
        receives and proves the new key while its old key remains usable.
        The encrypted item and every signed binding are persisted before any
        exact old key line is removed. A failure before the item is saved
        takes the new key off every prepared host again, so each keeps only
        its old key; a later failure keeps at least one working key on every
        prepared host. Either way the server-side exposure stays open for a
        user to review; only when every host has dropped the old key are the
        item's open exposures resolved.
        """
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        if not servers or any(not isinstance(server, str) or not server for server in servers):
            raise ValueError("at least one canonical shared server is required")
        vault = await self.vaults.get_vault(vault_id)
        item = await self.items.get_item(vault_id, item_id)
        if item.get("type") not in {"ssh_key", "break_glass"}:
            raise VaultStateError("only an SSH vault item can be rotated on hosts")
        key_change = await self._rotate_due_vault_key(vault_id, vault)
        vault_key_rotated = key_change is not None
        members_skipped = (key_change or {}).get("skipped")
        with _after_key_change(key_change):
            if vault_key_rotated:
                # The rotation re-wrapped every item key under the new version.
                vault = await self.vaults.get_vault(vault_id)
                item = await self.items.get_item(vault_id, item_id)
            payload = self.items.read_item(vault, item)
            old_public_key = payload.get("public_key")
            if not isinstance(old_public_key, str):
                raise VaultStateError("SSH vault item has no public key")
            old_fingerprint = crypto.ssh_public_fingerprint(old_public_key)
            if payload.get("public_fingerprint") != old_fingerprint:
                raise VaultStateError("SSH vault item public fingerprint is invalid")
        new_private = bytearray(self._new_ed25519_private_key())
        prepared: list[tuple[Mapping[str, Any], Mapping[str, Any], Any, VaultSshLease]] = []
        try:
            new_public_key = self._public_key_from_private(bytes(new_private), None)
            new_fingerprint = crypto.ssh_public_fingerprint(new_public_key)
            with _after_key_change(key_change):
                targets = await self._rotation_targets(
                    team, servers, vault, vault_id, item_id, old_fingerprint,
                )
            result: dict[str, Any] = {
                "rotated": False, "public_fingerprint": new_fingerprint, "hosts": [],
                "vault_key_rotated": vault_key_rotated, "item_written": False,
                "members_skipped": members_skipped or [],
            }
            if reported := (key_change or {}).get("reported_recovery_keys"):
                result["reported_recovery_keys"] = reported
            if (first := (key_change or {}).get("first_recipients")) is not None:
                result["first_recipients"] = first
            if gone := (key_change or {}).get("no_longer_listed"):
                result["no_longer_listed"] = gone
            if notes := key_change_notes(key_change):
                result["recovery_key_change_notes"] = notes
            outcomes: list[dict[str, Any]] = result["hosts"]
            try:
                await self._prepare_rotation_hosts(team, targets, new_public_key, new_private, prepared, outcomes)
                new_payload = dict(payload)
                new_payload.update({
                    "private_key_openssh": bytes(new_private).decode("utf-8"),
                    "public_key": new_public_key,
                    "public_fingerprint": new_fingerprint,
                })
                written = await self.items.write_item(
                    vault_id, item_id, str(item["type"]), new_payload,
                    expected_revision=_positive_int(item.get("revision"), "item.revision"),
                    retry_stale_once=False,
                )
                result["item_written"] = True
                bindings = await self._rebind_rotated_hosts(
                    team, vault, vault_id, item_id, new_fingerprint, prepared, outcomes,
                )
                await self._remove_old_keys(old_public_key, prepared, outcomes)
            except Exception as exc:
                if not result["item_written"]:
                    # Nothing was saved, so the vault still holds the old key
                    # every host kept: the new one would only be a dead line.
                    await self._withdraw_new_key(new_public_key, prepared, outcomes)
                return {**result, "error": vault_failure_reason(exc)}
            exposures = await self._resolve_rotated_exposures(
                vault_id, item_id, [shared for shared, _binding, _executor, _lease in prepared],
            )
            return {**result, "rotated": True, "item": written, "bindings": bindings, "exposures": exposures}
        finally:
            for _shared, _binding, _executor, lease in prepared:
                lease.close()
            for index in range(len(new_private)):
                new_private[index] = 0

    async def _rotate_due_vault_key(self, vault_id: str, vault: Mapping[str, Any]) -> dict[str, Any] | None:
        """Rotate the vault key first when the service says it is due.

        ``None`` when it was not; otherwise what the rotation answered.

        Refuses, before any server is touched, when this user may not rotate
        it or the rotation fails.
        """
        rotation = vault.get("rotation")
        if not (isinstance(rotation, Mapping) and rotation.get("required") is True):
            return None
        if vault.get("my_role") not in {"owner", "admin"}:
            raise VaultUserError(VAULT_ROTATION_NOT_PERMITTED.format(vault_id=vault_id))
        try:
            rotated = await self.rotation.rotate(vault_id)
        except Exception as exc:
            if isinstance(exc, APIError) and exc.status == 403:
                raise VaultUserError(VAULT_ROTATION_NOT_PERMITTED.format(vault_id=vault_id)) from exc
            raise VaultUserError(VAULT_ROTATION_FAILED.format(reason=vault_failure_reason(exc))) from exc
        return rotated or {}

    async def _prepare_rotation_hosts(
        self, team: str, targets: Sequence[tuple[Mapping[str, Any], Mapping[str, Any]]],
        new_public_key: str, new_private: bytearray,
        prepared: list[tuple[Mapping[str, Any], Mapping[str, Any], Any, VaultSshLease]],
        outcomes: list[dict[str, Any]],
    ) -> None:
        """Add and prove the new key on every target, beside its old key.

        A host joins *prepared* once the new key has logged in. A host that
        fails has its own half-done step undone here before the error
        propagates; the hosts already prepared are the caller's to undo.
        """
        for shared, binding in targets:
            server_id = str(shared["id"])
            login = str(binding["login_user"])
            lease = executor = None
            appended = False
            try:
                lease = await self.resolve_ssh({**shared, "is_shared": True, "team_slug": team})
                if lease is None:
                    raise VaultUserError("this server has no verified SSH route")
                executor = self._remote_executor(shared, lease)
                await executor.append_authorized_key(login, new_public_key)
                appended = True
                if await executor.verify_new_key(login, bytes(new_private)) is not True:
                    raise VaultUserError("the new key could not log in to this server")
            except Exception as exc:
                outcome = {"server_id": server_id, "status": "failed", "error": vault_failure_reason(exc)}
                outcomes.append(outcome)
                if appended and executor is not None:
                    left = await _remove_key_best_effort(executor, login, new_public_key)
                    if left is not None:
                        outcome.update({"status": "new_key_left", "error": left})
                if lease is not None:
                    lease.close()
                raise
            prepared.append((shared, binding, executor, lease))
            outcomes.append({"server_id": server_id, "status": "verified"})

    @staticmethod
    async def _withdraw_new_key(
        new_public_key: str,
        prepared: Sequence[tuple[Mapping[str, Any], Mapping[str, Any], Any, VaultSshLease]],
        outcomes: list[dict[str, Any]],
    ) -> None:
        """Take the unused new key off every prepared host, saying where it stays."""
        for shared, binding, executor, _lease in reversed(prepared):
            left = await _remove_key_best_effort(executor, str(binding["login_user"]), new_public_key)
            _host_outcome(outcomes, str(shared["id"])).update(
                {"status": "new_key_removed"} if left is None else {"status": "new_key_left", "error": left}
            )

    async def _rebind_rotated_hosts(
        self, team: str, vault: Mapping[str, Any], vault_id: str, item_id: str, new_fingerprint: str,
        prepared: Sequence[tuple[Mapping[str, Any], Mapping[str, Any], Any, VaultSshLease]],
        outcomes: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Point every prepared host's signed binding at the new key."""
        bindings: list[dict[str, Any]] = []
        for shared, binding, _executor, _lease in prepared:
            hostname = shared.get("hostname") or shared.get("host") or shared.get("public_ip")
            port = shared.get("port", 22)
            if not isinstance(hostname, str) or not hostname or isinstance(port, bool) or not isinstance(port, int):
                raise VaultStateError("bound server has no valid SSH destination")
            replacement = self.bindings.build_binding(
                vault=vault, target=f"shared_server:{shared['id']}",
                hostname=hostname, port=port, login_user=str(binding["login_user"]),
                vault_id=vault_id, vault_item_id=item_id, public_fingerprint=new_fingerprint,
                host_keys=tuple(binding["host_keys"]),
                binding_revision=_positive_int(binding.get("binding_revision"), "binding.binding_revision") + 1,
            )
            bindings.append(await self.bindings.put_team_binding(team, str(shared["id"]), replacement))
            _host_outcome(outcomes, str(shared["id"]))["status"] = "rebound"
        return bindings

    @staticmethod
    async def _remove_old_keys(
        old_public_key: str,
        prepared: Sequence[tuple[Mapping[str, Any], Mapping[str, Any], Any, VaultSshLease]],
        outcomes: list[dict[str, Any]],
    ) -> None:
        """Remove the old key from every prepared host: the irreversible final phase.

        Both credentials are persisted and every host is already proven with
        the new one, so a partial remote failure leaves the new credential
        usable and the exposure open.
        """
        for shared, binding, executor, _lease in prepared:
            outcome = _host_outcome(outcomes, str(shared["id"]))
            try:
                await executor.remove_authorized_key(str(binding["login_user"]), old_public_key)
            except Exception as exc:
                outcome.update({"status": "failed", "error": vault_failure_reason(exc)})
                raise
            outcome["status"] = "old_key_removed"

    async def _resolve_rotated_exposures(
        self, vault_id: str, item_id: str, servers: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Resolve the item's open exposures as rotated, saying where the old key went.

        The service no longer resolves an exposure when the key is replaced,
        because the old key may still be on a server. This runs only after
        every selected host dropped it. Never raises: the rotation itself has
        already succeeded.
        """
        outcome: dict[str, Any] = {"resolved": [], "needs_owner": False, "failed": []}
        note = "; ".join(
            f"old key removed from {server.get('name') or server.get('id')} ({str(server.get('id'))[:8]}), "
            "new-key login verified"
            for server in servers
        )[:500]
        try:
            listed = await self.list_exposures(vault_id=vault_id)
        except APIError as exc:
            if exc.status == 403:
                outcome["needs_owner"] = True
            else:
                outcome["failed"].append({"exposure_id": None, "reason": vault_failure_reason(exc)})
            return outcome
        except Exception as exc:
            outcome["failed"].append({"exposure_id": None, "reason": vault_failure_reason(exc)})
            return outcome
        rows = listed.get("data", []) if isinstance(listed, Mapping) else []
        for row in rows:
            if not isinstance(row, Mapping) or row.get("item_id") != item_id:
                continue
            if row.get("status", "open") != "open":
                continue
            exposure_id = str(row.get("exposure_id") or "")
            if not exposure_id:
                continue
            try:
                await self.rotation.resolve_exposure(vault_id, exposure_id, resolution="rotated", note=note)
            except APIError as exc:
                if exc.status == 409 and exc.code == "already_resolved":
                    # Older services resolve on the item write.
                    outcome["resolved"].append(exposure_id)
                elif exc.status == 403:
                    outcome["needs_owner"] = True
                else:
                    outcome["failed"].append({"exposure_id": exposure_id, "reason": vault_failure_reason(exc)})
                continue
            except Exception as exc:
                outcome["failed"].append({"exposure_id": exposure_id, "reason": vault_failure_reason(exc)})
                continue
            outcome["resolved"].append(exposure_id)
        return outcome

    async def _rotation_targets(
        self, team: str, servers: Sequence[str], vault: Mapping[str, Any], vault_id: str,
        item_id: str, old_fingerprint: str,
    ) -> list[tuple[Mapping[str, Any], Mapping[str, Any]]]:
        targets: list[tuple[Mapping[str, Any], Mapping[str, Any]]] = []
        seen: set[str] = set()
        for selector in servers:
            shared = await self._shared_server(team, selector)
            server_id = str(shared.get("id", ""))
            if not server_id or server_id in seen:
                raise ValueError("SSH rotation targets must be distinct canonical servers")
            seen.add(server_id)
            hostname = shared.get("hostname") or shared.get("host") or shared.get("public_ip")
            port = shared.get("port", 22)
            binding = shared.get("credential_binding")
            if not isinstance(hostname, str) or not hostname or isinstance(port, bool) or not isinstance(port, int):
                raise VaultStateError("bound server has no valid SSH destination")
            if not isinstance(binding, Mapping):
                raise VaultStateError("SSH rotation target has no native vault binding")
            verified = self.bindings.verify_binding(
                binding, vault, target=f"shared_server:{server_id}", hostname=hostname, port=port,
            )
            if verified.get("vault_id") != vault_id or verified.get("vault_item_id") != item_id:
                raise VaultStateError("SSH rotation target is bound to a different vault item")
            if verified.get("public_fingerprint") != old_fingerprint:
                raise VaultStateError("SSH rotation target binding does not match the current key")
            targets.append((shared, verified))
        return targets

    @staticmethod
    def _new_ed25519_private_key() -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

        return Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())

    async def list_exposures(self, *, vault_id: str) -> dict[str, Any]:
        cursor: str | None = None
        seen: set[str] = set()
        data: list[dict[str, Any]] = []
        while True:
            page = await self.rotation.list_exposures(vault_id, cursor=cursor)
            rows = page.get("data", [])
            if not isinstance(rows, list):
                raise VaultStateError("vault exposure list has an invalid response shape")
            data.extend(dict(row) for row in rows if isinstance(row, Mapping))
            meta = page.get("meta", {})
            next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
            if next_cursor is None:
                return {"data": data, "meta": {"next_cursor": None}}
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                raise VaultStateError("vault exposure list cursor is invalid")
            seen.add(next_cursor)
            cursor = next_cursor

    def cache_secret_reference(self, name: str, reference: Mapping[str, str]) -> None:
        """Cache an explicitly configured opaque native-secret reference.

        Names are never discovered by decrypting arbitrary vault items.  The
        cache keeps only identifiers, and consumers receive the secret value
        only through ``ServonautVaultProvider.get_secret``.
        """
        from servonaut.services.interfaces import _validate_secret_name

        validated_name = _validate_secret_name(name)
        vault_id = reference.get("vault_id")
        item_id = reference.get("item_id")
        if not isinstance(vault_id, str) or not isinstance(item_id, str):
            raise ValueError("native secret reference needs vault_id and item_id")
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        self._secret_references[validated_name] = {"vault_id": vault_id, "item_id": item_id}

    async def _secret_reference(self, name: str) -> Mapping[str, str] | None:
        reference = self._secret_references.get(name)
        if reference is not None:
            return dict(reference)
        # A native secret name is encrypted.  Discover it only by reading
        # items for vaults where this identity has a usable verified grant;
        # retain just its opaque identifiers, never the plaintext value.
        closed: Exception | None = None
        for summary in await self.vaults.list_vaults():
            vault_id = summary.get("vault_id")
            if isinstance(vault_id, str) and needs_app_update(summary, client_switch(self.vaults)):
                closed = closed or _update_needed(summary)
                continue
            if not isinstance(vault_id, str) or is_closed_personal(summary, client_switch(self.vaults)):
                continue
            try:
                vault = await self.vaults.get_vault(vault_id)
            except VaultIdentityApprovalNeeded as exc:
                closed = closed or exc
                continue
            if not isinstance(vault.get("my_grant"), Mapping):
                continue
            cursor: str | None = None
            seen: set[str] = set()
            refused: VaultItemRefused | None = None
            while True:
                page = await self.items.list_items(vault_id, cursor=cursor)
                rows = page.get("data", [])
                if not isinstance(rows, list):
                    raise VaultStateError("vault item list has an invalid response shape")
                for row in rows:
                    if not isinstance(row, Mapping) or row.get("type") != "secret":
                        continue
                    item_id = row.get("item_id")
                    if not isinstance(item_id, str):
                        raise VaultStateError("secret item metadata has no canonical id")
                    item = await self.items.get_item(vault_id, item_id)
                    try:
                        payload = self.items.read_item(vault, item)
                    except VaultItemRefused as exc:
                        refused = refused or exc  # said only if no other item has the name
                        continue
                    if payload.get("name") == name:
                        self._cache_verified_secret_item(vault_id, item_id, payload)
                        return dict(self._secret_references[name])
                meta = page.get("meta", {})
                next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
                if next_cursor is None:
                    break
                if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                    raise VaultStateError("vault item list cursor is invalid")
                seen.add(next_cursor)
                cursor = next_cursor
            closed = closed or refused
        if closed is not None:
            raise closed
        return None

    def _cache_verified_secret_item(self, vault_id: str, item_id: str, payload: Mapping[str, Any]) -> None:
        from servonaut.services.interfaces import _validate_secret_name

        name = payload.get("name")
        if not isinstance(name, str):
            return
        try:
            validated_name = _validate_secret_name(name)
        except (TypeError, ValueError):
            return
        self._secret_references[validated_name] = {"vault_id": vault_id, "item_id": item_id}

    async def resolve_exposure(self, *, vault_id: str, exposure_id: str, resolution: str, note: str | None = None) -> dict[str, Any]:
        return await self.rotation.resolve_exposure(vault_id, exposure_id, resolution=resolution, note=note or "")

    def _matches_in_vault(self, vault: Mapping[str, Any], vault_id: str, member: str) -> list[dict[str, Any]]:
        """Who in one vault answers to *member*."""
        matches: list[dict[str, Any]] = []
        roster = [entry for entry in vault.get("roster", []) if isinstance(entry, Mapping)]
        earlier = self._earlier_identities(vault)
        for entry in roster:
            if not self._member_matches(entry, member):
                continue
            identity = entry.get("identity")
            if not isinstance(identity, Mapping):
                continue
            fingerprint = self.pins.verify_identity(identity)
            numbers, more, note = self._member_numbers(vault, identity)
            matches.append({
                **more,
                **note,
                "vault_id": vault_id,
                "user_id": entry.get("user_id"),
                "display_name": entry.get("display_name"),
                "identity_id": identity.get("identity_id"),
                "fingerprint": fingerprint.hex(),
                "safety_number": numbers,
                "grantable": identity.get("grantable") is True,
                "approved_here": self.pins.is_pinned(identity) and not self.pins.differs_from_current(identity),
                "earlier_identities": earlier.get(entry.get("user_id"), []),
            })
        if member.isdigit():
            # A user who only has earlier identities in this vault can still be read out by number.
            rostered = {entry.get("user_id") for entry in roster}
            for user_id, rows in earlier.items():
                if str(user_id) == member and user_id not in rostered:
                    matches.append({
                        "vault_id": vault_id, "user_id": user_id, "display_name": None,
                        "identity_id": None, "fingerprint": None, "safety_number": None,
                        **(safety_numbers.json_fields(None) if client_switch(self.vaults).ready else {}),
                        "grantable": False, "approved_here": False, "earlier_identities": rows,
                    })
        return matches

    def _member_numbers(
        self, vault: Mapping[str, Any], identity: Mapping[str, Any],
    ) -> tuple[str | None, dict[str, Any], dict[str, str]]:
        """The number of a listed identity, what `--json` adds to it, and the sentence it needs."""
        shown = shown_of(self.vaults, vault, identity).numbers
        if not client_switch(self.vaults).ready:
            return shown.number, {}, {}
        said = {
            safety_numbers.State.WRONG: safety_numbers.WRONG_SENTENCE,
            safety_numbers.State.UNCHECKED:
                f"{safety_numbers.UNCHECKED_SENTENCE} {safety_numbers.UNCHECKED_REASON}",
        }.get(shown.state)
        note = {} if said is None else {_NUMBER_NOTE: said}
        return shown.number or None, safety_numbers.json_fields(shown), note

    async def own_numbers(self, remote: Mapping[str, Any] | None = None) -> safety_numbers.Numbers | None:
        """Our own numbers; ``None`` with the newer format off.

        They come from what this computer stored.  Keys never stored here count
        only where the listed record matches the one this computer derives.
        *remote* is an identity status already read.
        """
        switch, local = client_switch(self.vaults), self.store.identity
        if not switch.ready or local is None:
            return None
        fingerprint = bytes.fromhex(local.fingerprint)
        published = self.state.published_keys(fingerprint)
        if remote is None:
            try:
                remote = await self.identity.status()
            except Exception as exc:  # the number is shown from what is stored
                logger.debug("Could not ask what the service lists for us: %s", type(exc).__name__)
        wire = remote.get("identity") if isinstance(remote, Mapping) else None
        if not isinstance(wire, Mapping) or wire.get("fingerprint") != local.fingerprint:
            wire = {}
        alarm, matched = False, None
        if wire and switch.usable():
            me = OwnIdentity(
                local.identity_id, local.user_id, bytes(local.signing_seed), bytes(local.encryption_secret_key))
            try:
                if check_own_record(me, wire, published=published) is OwnRecord.PUBLISHED:
                    matched = bytes.fromhex(wire["keys_v2"]["keys_fingerprint"])
            except VaultRefused as exc:
                alarm = exc.code in ("own_keys_differ", "own_keys_vanished")
        if published is None and matched is not None:
            return safety_numbers.covering(fingerprint, matched)
        return safety_numbers.own(
            switch, self.state, fingerprint, listed_record=wire.get("keys_v2"), alarm=alarm)

    async def keys_still_to_publish(self) -> bool:
        """Whether this app will publish newer keys it has not published yet.

        The safety number people compare changes then, so none is shown before.
        """
        switch, local = client_switch(self.vaults), self.store.identity
        if not switch.usable() or local is None:
            return False
        if self.state.published_keys(bytes.fromhex(local.fingerprint)) is not None:
            return False
        try:
            remote = await self.identity.status()
        except Exception as exc:  # the number is shown from what is stored
            logger.debug("Could not ask whether keys are published: %s", type(exc).__name__)
            return False
        settings = remote.get("settings") if isinstance(remote, Mapping) else None
        newer = settings.get("format2") if isinstance(settings, Mapping) else None
        return isinstance(newer, Mapping) and newer.get("publish_keys_enabled") is True

    async def verify_member(self, *, member: str) -> dict[str, Any]:
        """Return one verified roster identity's safety number.

        The CLI supplies a member selector, while identity verification remains
        vault-scoped: every candidate comes from a complete, signed vault
        response before its fingerprint is shown.
        """
        matches: list[dict[str, Any]] = []
        unread = False
        for summary in await self.vaults.list_vaults():
            vault_id = summary.get("vault_id")
            if not isinstance(vault_id, str) or is_closed_personal(summary, client_switch(self.vaults)):
                continue
            vault = await self.vaults.fetch_vault(vault_id)
            try:
                self.vaults.verify_vault(vault)
            except VaultIdentityApprovalNeeded as stop:
                # A closed vault still lists its members: safety numbers come from self-signed identities.
                if not stop.identities:  # no approval leads on from here
                    unread = True
                    continue
            except (VaultKeyReportedError, crypto.UnknownSignerError):
                unread = True
                continue
            # Only what is stored: "approved here" must not count what a stopped read merely saw.
            matches += self._matches_in_vault(vault, vault_id, member)
        if not matches:
            also = "; some vaults couldn't be read" if unread else ""
            raise VaultUserError(f"nobody of that name or number is in a vault this computer can read{also}")
        merged = self._merge_member_matches(matches)
        if len(merged) != 1:
            raise VaultUserError("more than one member matches; use the numeric user id")
        note = merged[0].pop(_NUMBER_NOTE, None)
        return merged[0] if note is None else NumberNoted(note, **merged[0])

    @staticmethod
    def _merge_member_matches(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """One match per user and identity: the same teammate in several vaults is not ambiguous.

        A row that only has earlier identities (no current one in its vault)
        joins the current-identity match of the same user.
        """
        groups: dict[tuple[Any, Any], dict[str, Any]] = {}
        for match in (row for row in matches if row["fingerprint"] is not None):
            group = groups.setdefault((match["user_id"], match["fingerprint"]), {**match, "earlier_identities": []})
            group["earlier_identities"] = VaultCommandService._join_earlier(group, match)
        for match in (row for row in matches if row["fingerprint"] is None):
            same_user = [group for key, group in groups.items() if key[0] == match["user_id"]]
            if len(same_user) == 1:
                same_user[0]["earlier_identities"] = VaultCommandService._join_earlier(same_user[0], match)
            elif not same_user:
                group = groups.setdefault((match["user_id"], None), {**match, "earlier_identities": []})
                group["earlier_identities"] = VaultCommandService._join_earlier(group, match)
            else:
                groups[(match["user_id"], "ambiguous")] = match
        return list(groups.values())

    @staticmethod
    def _join_earlier(group: Mapping[str, Any], match: Mapping[str, Any]) -> list[dict[str, Any]]:
        joined = {row["identity_id"]: row for row in group["earlier_identities"]}
        for row in match["earlier_identities"]:
            joined.setdefault(row["identity_id"], row)
        return list(joined.values())

    async def import_keys(
        self,
        *,
        source: str,
        vault_id: str,
        path: str | None = None,
        private_key: str | bytes | None = None,
        passphrase: bytes | None = None,
        source_ref: str | None = None,
        name: str | None = None,
        break_glass_from_cidrs: Sequence[str] | None = None,
        known_keys: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Validate SSH material locally then encrypt it as a fresh vault item.

        File selection and Bitwarden unlocking belong to callers.  Tests and
        other surfaces may provide key bytes directly, keeping this service
        free of terminal input and subprocess credential handling.

        With *break_glass_from_cidrs* the key becomes the team's ``break_glass``
        item: an emergency root key that CA enrollment appends to a host's
        ``authorized_keys``, usable only from those source networks.

        *known_keys* (the result of ``stored_keys``) replaces the per-key vault
        listing for a run of several imports: a duplicate is refused from it,
        and each key stored here is added to it. The service's own duplicate
        refusal (409 ``duplicate_item``) remains the backstop.
        """
        if source not in {"ssh", "bitwarden"}:
            raise ValueError("unsupported SSH import source")
        default_name = Path(path).name if source == "ssh" and path else "Imported SSH key"
        item_name = clean_item_name(
            name if name is not None and terminal_safe(name).strip() else default_name,
            truncate=True,
        )
        break_glass: dict[str, Any] | None = None
        if break_glass_from_cidrs is not None:
            if source != "ssh":
                raise VaultUserError("break-glass keys can only be imported from local OpenSSH files")
            vault = await self.vaults.get_vault(vault_id)
            if vault.get("kind") != "team":
                raise VaultUserError("break-glass keys can only be imported into a team vault")
            if vault.get("my_role") not in {"owner", "admin"}:
                raise VaultUserError("only a team owner or admin can import a break-glass key")
            break_glass = {"logins": ["root"], "from_cidrs": normalized_cidrs(break_glass_from_cidrs)}
        if private_key is None:
            if source != "ssh" or not path:
                raise ValueError("the selected SSH key material must be supplied by the caller")
            private_key = Path(path).read_bytes()
        private_bytes = bytearray(private_key.encode("utf-8") if isinstance(private_key, str) else private_key)
        try:
            try:
                public_key = self._public_key_from_private(bytes(private_bytes), passphrase)
            except ValueError as exc:
                raise VaultUserError(
                    "this is not an SSH private key Servonaut can read: it must be an OpenSSH private key, unlocked or with its passphrase"
                ) from exc
            fingerprint = crypto.ssh_public_fingerprint(public_key)
            if known_keys is not None:
                known = known_keys.get(fingerprint)
                if known is not None:
                    raise await self._duplicate_key_error(vault_id, fingerprint, known.get("item_id"))
            else:
                for row in (await self.list_items(vault_id=vault_id))["data"]:
                    if row.get("deleted") or row.get("deleted_at"):
                        continue
                    if row.get("public_fingerprint") == fingerprint:
                        raise await self._duplicate_key_error(vault_id, fingerprint, row.get("item_id"))
            item_id = str(uuid.uuid4())
            payload = {
                "name": item_name,
                "notes": "",
                "private_key_openssh": bytes(private_bytes).decode("utf-8"),
                "public_key": public_key,
                "public_fingerprint": fingerprint,
                "key_type": public_key.split()[0],
                "comment": " ".join(public_key.split()[2:]) or None,
                "source": {"kind": "imported_file" if source == "ssh" else "imported_bitwarden", "ref": source_ref or path},
            }
            item_type = "ssh_key"
            if break_glass is not None:
                payload.update(break_glass)
                item_type = "break_glass"
            try:
                result = await self.items.write_item(vault_id, item_id, item_type, payload, expected_revision=0)
            except APIError as exc:
                if exc.status != 409 or exc.code != "duplicate_item":
                    raise
                details = exc.details if isinstance(exc.details, dict) else {}
                raise await self._duplicate_key_error(
                    vault_id, fingerprint, details.get("existing_item_id"),
                ) from exc
            if isinstance(known_keys, MutableMapping):
                known_keys[fingerprint] = {"item_id": item_id, "name": item_name}
            return {"item_id": item_id, "name": item_name, "type": item_type, "public_fingerprint": fingerprint, "item": result}
        finally:
            for index in range(len(private_bytes)):
                private_bytes[index] = 0

    async def _duplicate_key_error(
        self, vault_id: str, fingerprint: str, existing_item_id: Any,
    ) -> VaultDuplicateKey:
        """The refusal for a key the vault already holds, naming it when readable."""
        name: str | None = None
        if isinstance(existing_item_id, str):
            try:
                item = await self.items.get_item(vault_id, existing_item_id)
                name = await self._ssh_key_display_name(vault_id, item)
            except Exception:  # the refusal stands even when the name cannot be read
                name = None
        return VaultDuplicateKey(
            existing_item_id=existing_item_id if isinstance(existing_item_id, str) else None,
            existing_name=name, fingerprint=fingerprint,
        )

    async def stored_keys(self, *, vault_id: str) -> dict[str, dict[str, Any]]:
        """Live keys of *vault_id* by public fingerprint: ``{"item_id", "name"}``.

        Names exist only for SSH key items among the first few the picker names;
        others are ``None``. The first row wins when a fingerprint repeats.
        """
        listing = await self.list_items(vault_id=vault_id)
        rows = listing["data"]
        names = {
            choice["item_id"]: choice.get("name")
            for choice in await self.ssh_key_choices(vault_id=vault_id, listing=listing)
        }
        stored: dict[str, dict[str, Any]] = {}
        for row in rows:
            fingerprint = row.get("public_fingerprint")
            if row.get("deleted") or row.get("deleted_at") or not isinstance(fingerprint, str) or not fingerprint:
                continue
            item_id = row.get("item_id")
            stored.setdefault(fingerprint, {"item_id": item_id, "name": names.get(item_id)})
        return stored

    async def bind(
        self,
        *, vault_id: str, server: str, item_id: str, team: str | None,
        login: str | None, pin_host_key: bool, host_keys: Sequence[str] = (),
        replace_existing: bool = True, own_rows: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Write a signed binding only after an explicit host-pin decision.

        The first binding pins *host_keys* when given, otherwise the keys this
        machine already trusts for the server (from an earlier SSH login).
        *own_rows* are the user's own servers: when one of them is the shared
        server, the keys trusted under its own name count too, since that is
        where connecting to it records them.
        With ``replace_existing=False`` a shared server that already has a
        credential_binding is refused instead of updated.
        """
        if not team:
            raise ValueError("a team is required to bind a shared server")
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        shared = await self._shared_server(team, server)
        if not replace_existing and shared.get("credential_binding"):
            raise VaultUserError("already has a team key: left alone")
        hostname = shared.get("hostname") or shared.get("host") or shared.get("public_ip")
        port = shared.get("port", 22)
        if not isinstance(hostname, str) or not hostname or isinstance(port, bool) or not isinstance(port, int):
            raise VaultStateError("shared server lacks a valid SSH destination")
        vault = await self.vaults.get_vault(vault_id)
        item = await self.items.get_item(vault_id, item_id)
        payload = self.items.read_item(vault, item)
        host_keys, revision = self._binding_pins(
            shared, vault, hostname, port, pin_host_key, host_keys, own_rows=own_rows,
        )
        login_user = login or shared.get("login_user") or shared.get("username")
        if not isinstance(login_user, str) or not login_user:
            raise ValueError("a non-empty SSH login is required")
        target = f"shared_server:{shared['id']}"
        binding = self.bindings.build_binding(
            vault=vault, target=target, hostname=hostname, port=port,
            login_user=login_user, vault_id=vault_id, vault_item_id=item_id,
            public_fingerprint=str(payload["public_fingerprint"]), host_keys=host_keys,
            binding_revision=revision,
        )
        return await self.bindings.put_team_binding(team, str(shared["id"]), binding)

    async def bind_personal(
        self,
        *, vault_id: str, item_id: str, provider: str, instance_id: str,
        hostname: str, port: int, login: str, host_keys: Sequence[str],
        replace_existing: bool = True,
    ) -> dict[str, Any]:
        """Create or update a signed binding for one personal instance.

        Personal inventory deliberately omits bindings, so the existing record
        is read from its signed canonical endpoint before its revision can be
        advanced.  Host pins are explicit caller input and required for use.
        With ``replace_existing=False`` a server that already has a binding
        is refused instead of updated.
        """
        _uuid(vault_id, "vault_id")
        _uuid(item_id, "item_id")
        normalized_provider, normalized_instance_id = personal_target(provider, instance_id)
        if (not isinstance(hostname, str) or not hostname or hostname != hostname.strip()
                or any(character.isspace() for character in hostname)
                or any(character in hostname for character in "*!?[]")):
            raise ValueError("personal binding hostname is invalid")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("personal binding port is invalid")
        if not isinstance(login, str) or not login:
            raise ValueError("personal binding login is required")
        if not host_keys:
            raise ValueError("personal binding requires verified host pins")
        self.bindings._validate_host_keys(host_keys)
        vault = await self.vaults.get_vault(vault_id)
        refusal = self.own_server_key_refusal(vault)
        if refusal is not None:
            raise VaultUserError(refusal)
        item = await self.items.get_item(vault_id, item_id)
        payload = self.items.read_item(vault, item)
        fingerprint = payload.get("public_fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint.startswith("SHA256:"):
            raise VaultStateError("personal binding item has no verified SSH fingerprint")
        target = f"instance:{normalized_provider}:{normalized_instance_id}"
        existing, existing_target = await self._personal_binding(
            normalized_provider, normalized_instance_id, fresh=True,
        )
        if existing is not None and not replace_existing:
            raise VaultUserError("this server already has a vault key")
        if existing is None:
            revision = 1
        else:
            # The existing binding only has to be ours: its address may be the
            # one that changed (a cloud server's public IP after a restart).
            # It may name another vault than the new key's (a personal key replaced by a team vault's).
            existing_vault_id = str(existing.get("vault_id") or "")
            existing_vault = vault
            if existing_vault_id and existing_vault_id != vault_id:
                _uuid(existing_vault_id, "binding.vault_id")
                existing_vault = await self.vaults.get_vault(existing_vault_id)
            verified = self.bindings.verify_binding(
                existing, existing_vault, target=existing_target,
                hostname=str(existing.get("hostname") or ""), port=existing.get("port"),
            )
            revision = _positive_int(verified.get("binding_revision"), "binding.binding_revision") + 1
        binding = self.bindings.build_binding(
            vault=vault, target=target, hostname=hostname, port=port,
            login_user=login, vault_id=vault_id, vault_item_id=item_id,
            public_fingerprint=fingerprint, host_keys=host_keys, binding_revision=revision,
        )
        try:
            result = await self.bindings.put_personal_binding(
                normalized_provider, normalized_instance_id, binding,
            )
        except APIError as exc:
            if normalized_provider == CUSTOM_PROVIDER and exc.status == 404:
                raise VaultUserError(
                    "this Servonaut service does not accept vault keys for custom servers yet"
                ) from exc
            if exc.status == 422 and exc.code == "item_mismatch":
                # The vault passed the check above, so the key itself or the user's role changed since.
                raise VaultUserError(
                    OWN_SERVER_KEY_REFUSED if vault.get("kind") == "personal" else OWN_SERVER_TEAM_KEY_REFUSED
                ) from exc
            raise
        finally:
            # Whatever the PUT did, the remembered answer may no longer be the stored one.
            self._forget_personal_binding(normalized_provider, normalized_instance_id)
            self._discard_lost_team_key(normalized_provider, normalized_instance_id)
        self._binding_generation += 1
        return result

    async def bind_imported_bitwarden_ref(
        self,
        *, vault_id: str, item_id: str, team: str, server_id: str,
        source_ref: str, login: str | None = None, clear_legacy: bool = False,
    ) -> dict[str, Any]:
        """Migrate one matching team Bitwarden SSH ref after a native proof.

        The legacy reference is only cleared after the native binding has
        created a private-agent lease and a strict pinned SSH ``true`` command
        succeeds.  Declining ``clear_legacy`` and every failure retain it.
        """
        if not isinstance(source_ref, str) or not source_ref:
            raise ValueError("the imported Bitwarden source reference is required")
        shared = await self._shared_server(team, server_id)
        canonical_server_id = shared.get("id")
        if not isinstance(canonical_server_id, str) or not canonical_server_id:
            raise VaultStateError("shared server has no canonical id")
        legacy = await self.teams.get_team_server_ssh_ref(team, canonical_server_id)
        legacy_ref = legacy.get("ssh_credential_ref") if isinstance(legacy, Mapping) else None
        if (not isinstance(legacy, Mapping) or legacy.get("ssh_credential_provider") != "bitwarden_pm"
                or not isinstance(legacy_ref, Mapping) or legacy_ref.get("item_id") != source_ref):
            raise VaultStateError("the server's Bitwarden reference does not match the imported key")
        binding = await self.bind(
            vault_id=vault_id, item_id=item_id, team=team, server=canonical_server_id,
            login=login, pin_host_key=True,
        )
        if not isinstance(binding, Mapping) or binding.get("source") != "servonaut_vault":
            raise VaultStateError("native binding was not accepted by the server")
        lease: VaultSshLease | None = None
        try:
            lease = await self.resolve_ssh({
                **shared, "id": canonical_server_id, "is_shared": True,
                "team_slug": team, "credential_binding": dict(binding),
            })
            if lease is None or lease.source != "vault":
                raise VaultStateError("new native binding could not create a verified SSH lease")
            result = await self._remote_executor({**shared, "credential_binding": dict(binding)}, lease).run(("true",))
            if getattr(result, "returncode", None) != 0:
                raise VaultStateError("new native SSH credential proof failed")
        except Exception as exc:
            return {"bound": True, "verified": False, "legacy_cleared": False, "error": str(exc)}
        finally:
            if lease is not None:
                lease.close()
        if clear_legacy is not True:
            return {"bound": True, "verified": True, "legacy_cleared": False}
        deleted = await self.teams.delete_team_server_ssh_ref(team, canonical_server_id)
        return {"bound": True, "verified": True, "legacy_cleared": deleted is True}

    @_explains_closed
    async def setup_escrow(
        self, *, vault_id: str, label: str,
        recovery_confirmation: Callable[[str], bool | Awaitable[bool]] | None = None,
        ask: KeyChangeAnswer | None = None, terminal: bool = False,
    ) -> dict[str, Any]:
        """Register an offline escrow recipient, give it the vault key and return the one-time key.

        For a vault of the newer format see ``recovery_setup.make``: it needs a
        *terminal*, may *ask* about unfinished keys and does not return the key.

        ``can_open_vault`` is ``False`` when the key was registered but the
        vault key could not be given to it; a grant run repeats that.
        """
        check_label(label)
        vault = await self.vaults.get_vault(vault_id)
        if _verified_newer(self.vaults, vault_id):
            made = await recovery_setup.make(
                self.vaults, vault_id, label, confirm=recovery_confirmation, ask=ask, terminal=terminal,
                key_change=lambda: self.rotate(vault_id=vault_id, ask=ask))
            if said := _recognised(self.vaults, vault_id):
                made = {**made, "notes": [*made.get("notes", ()), *said]}
            return made
        identity = current_identity(self.store)
        # A key made for a vault that cannot be opened here would open nothing.
        self.vaults.open_my_grant(vault)
        require_current_grant(vault)
        self.vaults.require_no_key_change_due(vault_id)
        remote_identity = self._identity_in_vault(vault, str(identity.identity_id))
        if remote_identity is not None and remote_identity.get("grantable") is not True:
            raise VaultStateError("a non-grantable identity cannot register an escrow")
        raw_key = bytearray(secrets.token_bytes(32))
        recovery_key = crypto.format_recovery_key(bytes(raw_key), prefix="SVTR1")
        escrow_id = str(uuid.uuid4())
        if recovery_confirmation is not None and not await self._confirmed(
                recovery_confirmation, ShownRecoveryKey(recovery_key, short_id(escrow_id))):
            for index in range(len(raw_key)):
                raw_key[index] = 0
            raise VaultUserError("escrow recovery key was not confirmed")
        try:
            enc_public_key = crypto.x25519_public(bytes(raw_key))
            signature = crypto.sign(
                identity_signing_seed(identity),
                crypto.escrow_message(vault_id, escrow_id, enc_public_key, label, str(identity.identity_id)),
            )
            result = await self.vaults._signed(
                "POST", f"/api/v1/vaults/{vault_id}/escrow", {
                    "escrow_id": escrow_id,
                    "label": label,
                    "enc_public_key": base64.b64encode(enc_public_key).decode("ascii"),
                    "signature": base64.b64encode(signature).decode("ascii"),
                },
            )
            answer = {"escrow": result, "escrow_id": escrow_id, "recovery_key": recovery_key}
            answer.update(await self._open_vault_to(vault_id, escrow_id, enc_public_key, identity))
            return answer
        finally:
            for index in range(len(raw_key)):
                raw_key[index] = 0

    async def _open_vault_to(
        self, vault_id: str, escrow_id: str, enc_public_key: bytes, identity: Any,
    ) -> dict[str, Any]:
        """Give a newly registered recovery key the vault key; never raises for a refusal."""
        try:
            vault = await self.vaults.get_vault(vault_id)
            outcome = await grant_recovery_keys(self.vaults, vault, [(escrow_id, enc_public_key)], identity)
        except Exception as exc:  # the key is registered: the person must hear that it cannot open yet
            return {"can_open_vault": False, "grant_error": vault_failure_reason(exc)}
        return {"can_open_vault": escrow_id in outcome.ready}

    async def recover_escrow(
        self, *, vault_id: str, escrow_key: str, ask: KeyChangeAnswer | None = None,
    ) -> dict[str, Any]:
        """Use an offline escrow key for the two-step, server-bound recovery.

        For a vault of the newer format see ``recovery_use.recover``: it changes
        the vault key at once and may *ask* about that.
        """
        refusal = await self.escrow_recovery_refusal(vault_id)
        if refusal is not None:
            raise VaultUserError(refusal)
        try:
            vault, stopped = await self.vaults.get_vault(vault_id), False
        except recovery_read.STOPS:
            if self.vaults.stopped_read(vault_id) is None:
                raise
            vault, stopped = None, True
        if stopped or _verified_newer(self.vaults, vault_id):
            return await recovery_use.recover(
                self.rotation, vault_id, escrow_key, ask=ask,
                key_change=lambda answer, typed, declined, record: self.rotation.rotate(
                    vault_id, ask=answer, typed=typed, turned_down=declined, record=record))
        switch = getattr(self.vaults, "_switch", None)
        if switch is not None and switch.ready and escrow_key.strip().upper().startswith("SVTR2"):  # a step back
            raise VaultUserError(NEWER_KEY_OLDER_VAULT)
        # An app that reads the newer format judges such an answer itself, at the read.
        if (switch is None or not switch.ready) and needs_app_update(vault, switch):
            raise _update_needed(vault)
        identity = current_identity(self.store)
        self.vaults.require_own_not_reported(vault, identity)
        raw_key = bytearray(crypto.parse_recovery_key(escrow_key, prefix="SVTR1"))
        try:
            enc_public_key = crypto.x25519_public(bytes(raw_key))
            escrow = self._matching_escrow(vault, enc_public_key)
            escrow_id = str(escrow["escrow_id"])
            response = await self.vaults._signed(
                "POST", f"/api/v1/vaults/{vault_id}/escrow/{escrow_id}/recovery-challenge", {}
            )
            grant = response.get("escrow_grant")
            challenge = response.get("challenge")
            if not isinstance(grant, Mapping) or not isinstance(challenge, Mapping):
                raise VaultStateError("escrow recovery response is incomplete")
            version = self._version(vault, _positive_int(response.get("version"), "escrow recovery version"))
            vault_key = self._verify_escrow_grant(
                vault, grant, escrow_id, enc_public_key, bytes(raw_key), version
            )
            proof = crypto.open_sealed(
                self._b64(challenge.get("sealed"), "challenge.sealed"), enc_public_key, bytes(raw_key)
            )
            if len(proof) != 40:
                raise VaultStateError("escrow recovery challenge has an invalid proof")
            sealed = crypto.seal(vault_key, identity_encryption_public(identity))
            version_key = self._b64(version.get("public_key"), "version.public_key")
            signature = crypto.sign(
                identity_signing_seed(identity),
                crypto.grant_message(vault_id, str(vault["scope"]), _positive_int(version.get("version"), "version.version"), version_key,
                    int(identity.user_id), str(identity.identity_id), identity.fingerprint_raw, sealed,
                    str(identity.identity_id)),
            )
            return await self.vaults._signed(
                "POST", f"/api/v1/vaults/{vault_id}/escrow/{escrow_id}/recover", {
                    "proof": base64.b64encode(proof).decode("ascii"),
                    "grant": {
                        "recipient_user_id": int(identity.user_id),
                        "recipient_identity_id": str(identity.identity_id),
                        "sealed_private_key": base64.b64encode(sealed).decode("ascii"),
                        "signature": base64.b64encode(signature).decode("ascii"),
                    },
                },
            )
        except APIError as exc:
            # Let in since the check above, or the list did not say so: the same words.
            if exc.code != "already_granted":
                raise
            raise VaultUserError(_ALREADY_OPEN) from exc
        finally:
            for index in range(len(raw_key)):
                raw_key[index] = 0

    async def _approval_after_reveal(self, device_id: str) -> dict[str, Any]:
        """Poll the pinned approval read until the pending peer reveals once."""
        delay = float(self.config.vault.approval_poll_initial_seconds)
        maximum = float(self.config.vault.approval_poll_max_seconds)
        deadline: datetime_module.datetime | None = None
        while True:
            if deadline is not None and datetime_module.datetime.now(datetime_module.timezone.utc) >= deadline:
                raise VaultStateError("device approval expired before a safety-number comparison")
            response = await self.api.request_signed(
                "GET", f"/api/v1/vault/devices/{device_id}/approval",
                device=self.store.signer(), timeout=self.config.vault.request_timeout_seconds,
            )
            if not isinstance(response, dict):
                raise VaultStateError("device approval response is malformed")
            response_expiry = response.get("expires_at")
            if response_expiry is not None:
                observed = self._approval_deadline(response_expiry)
                deadline = observed if deadline is None else min(deadline, observed)
            state = response.get("state")
            if state == "revealed":
                return response
            if state in {"rejected", "expired", "approved"}:
                raise VaultStateError("device approval ended before a safety-number comparison")
            if state != "challenged":
                raise VaultStateError("device approval entered an invalid state")
            sleep_for = delay
            if deadline is not None:
                remaining = (deadline - datetime_module.datetime.now(datetime_module.timezone.utc)).total_seconds()
                if remaining <= 0:
                    raise VaultStateError("device approval expired before a safety-number comparison")
                sleep_for = min(sleep_for, remaining)
            await asyncio.sleep(sleep_for)
            delay = min(delay * 2, maximum)

    @staticmethod
    def _approval_deadline(value: Any) -> datetime_module.datetime:
        if not isinstance(value, str) or not value:
            raise VaultStateError("pending device approval has no valid expiry")
        try:
            parsed = datetime_module.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise VaultStateError("pending device approval has no valid expiry") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise VaultStateError("pending device approval expiry must include a timezone")
        deadline = parsed.astimezone(datetime_module.timezone.utc)
        if deadline <= datetime_module.datetime.now(datetime_module.timezone.utc):
            raise VaultStateError("pending device approval has expired")
        return deadline

    @classmethod
    def _reset_expired(cls, value: Any) -> bool:
        """Whether the deadline *value* has passed; false where it cannot be read."""
        try:
            parsed = datetime_module.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return parsed <= datetime_module.datetime.now(datetime_module.timezone.utc)
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _reset_deadline(value: Any) -> datetime_module.datetime:
        if not isinstance(value, str) or not value:
            raise VaultStateError("identity reset has no valid expiry")
        try:
            parsed = datetime_module.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise VaultStateError("identity reset has no valid expiry") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise VaultStateError("identity reset expiry must include a timezone")
        deadline = parsed.astimezone(datetime_module.timezone.utc)
        if deadline <= datetime_module.datetime.now(datetime_module.timezone.utc):
            raise VaultStateError("identity reset has expired")
        return deadline

    @staticmethod
    async def _confirmed(
        callback: Callable[[str], bool | Awaitable[bool]], value: str,
    ) -> bool:
        result = callback(value)
        if hasattr(result, "__await__"):
            result = await result
        return result is True

    def _approval_safety_number(
        self, pin: Any, approval: Mapping[str, Any], approver_nonce: bytes,
    ) -> str:
        device = approval.get("device")
        if not isinstance(device, Mapping) or str(device.get("device_id")) != pin.device_id:
            raise VaultStateError("approval device changed after it was pinned")
        sig = self._b64(device.get("device_sig_public_key"), "approval.device_sig_public_key")
        enc = self._b64(device.get("device_enc_public_key"), "approval.device_enc_public_key")
        nonce = self._b64(approval.get("device_nonce"), "approval.device_nonce")
        if sig != pin.device_sig_public_key or enc != pin.device_enc_public_key:
            raise VaultStateError("approval device keys changed after they were pinned")
        if crypto.device_commitment(pin.device_id, sig, enc, nonce) != pin.commitment:
            raise VaultStateError("approval device commitment does not match")
        identity = current_identity(self.store)
        return crypto.sas(pin.device_id, identity.fingerprint_raw, sig, enc, nonce, approver_nonce)

    def _earlier_identities(self, vault: Mapping[str, Any]) -> dict[Any, list[dict[str, Any]]]:
        """Verified identities in the vault that are no longer a member's current one, by user id."""
        identities = identities_of(vault, {})
        if not isinstance(identities, Mapping):
            return {}
        active = self.vaults._active_identity_ids(vault)
        found: dict[Any, list[dict[str, Any]]] = {}
        for key, identity in identities.items():
            if not isinstance(identity, Mapping) or str(identity.get("identity_id")) != str(key) or str(key) in active:
                continue
            self.pins.verify_identity(identity)
            approved_here = self.pins.is_pinned(identity)
            numbers, more, _note = self._member_numbers(vault, identity)
            if not approved_here and more:
                more = safety_numbers.json_fields(None)
            # A number this computer does not trust is never read out from here.
            found.setdefault(identity.get("user_id"), []).append({
                **more,
                "identity_id": str(key),
                "safety_number": numbers if approved_here else None,
                "approved_here": approved_here,
            })
        return found

    @staticmethod
    def _member_matches(entry: Mapping[str, Any], selector: str) -> bool:
        return selector in {
            str(entry.get("user_id", "")),
            str(entry.get("display_name", "")),
            str(entry.get("email", "")),
        }

    @staticmethod
    def _public_key_from_private(private_key: bytes, passphrase: bytes | None) -> str:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_private_key

        try:
            key = load_ssh_private_key(private_key, password=passphrase)
            return key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
        except (TypeError, ValueError, UnicodeDecodeError) as exc:
            raise ValueError("SSH private key is invalid or needs its passphrase supplied by the caller") from exc

    def _binding_pins(
        self, shared: Mapping[str, Any], vault: Mapping[str, Any], hostname: str, port: int, explicit_pin: bool,
        host_keys: Sequence[str] = (), *, own_rows: Sequence[Mapping[str, Any]] = (),
    ) -> tuple[tuple[str, ...], int]:
        existing = shared.get("credential_binding")
        target = f"shared_server:{shared.get('id')}"
        if isinstance(existing, Mapping) and existing.get("source") == "servonaut_vault":
            verified = self.bindings.verify_binding(existing, vault, target=target, hostname=hostname, port=port)
            return tuple(verified["host_keys"]), _positive_int(verified.get("binding_revision"), "binding.binding_revision") + 1
        if not explicit_pin and not host_keys:
            raise HostKeysNeeded(looked_up_trusted_keys=False)
        pins = list(host_keys) or trusted_host_keys(shared, hostname, port)
        own = own_twin(shared, own_rows) if not pins else None
        if own is not None:
            pins = trusted_host_keys(own, hostname, port)
        if not pins:
            raise HostKeysNeeded(looked_up_trusted_keys=True)
        self.bindings._validate_host_keys(pins)
        return tuple(pins), 1

    @staticmethod
    def _identity_in_vault(vault: Mapping[str, Any], identity_id: str) -> Mapping[str, Any] | None:
        identities = identities_of(vault)
        if isinstance(identities, Mapping):
            identity = identities.get(identity_id)
            return identity if isinstance(identity, Mapping) else None
        return None

    @staticmethod
    def _version(vault: Mapping[str, Any], number: int) -> Mapping[str, Any]:
        for version in vault.get("versions", []):
            if isinstance(version, Mapping) and _positive_int(version.get("version"), "version.version") == number:
                return version
        raise VaultStateError("vault version is absent from its verified chain")

    @staticmethod
    def _b64(value: Any, field: str) -> bytes:
        if not isinstance(value, str):
            raise VaultStateError(f"{field} must be a base64 string")
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, UnicodeError) as exc:
            raise VaultStateError(f"{field} is invalid base64") from exc
        if base64.b64encode(decoded).decode("ascii") != value:
            raise VaultStateError(f"{field} is non-canonical base64")
        return decoded

    def _matching_escrow(self, vault: Mapping[str, Any], enc_public_key: bytes) -> Mapping[str, Any]:
        for escrow in vault.get("escrow", []):
            if isinstance(escrow, Mapping) and self._b64(escrow.get("enc_public_key"), "escrow.enc_public_key") == enc_public_key:
                return escrow
        raise VaultStateError(ESCROW_KEY_NOT_REGISTERED)

    def _verify_escrow_grant(
        self, vault: Mapping[str, Any], grant: Mapping[str, Any], escrow_id: str,
        escrow_public: bytes, escrow_secret: bytes, version: Mapping[str, Any],
    ) -> bytes:
        granter_id = grant.get("granter_identity_id")
        identities = identities_of(vault)
        granter = identities.get(granter_id) if isinstance(identities, Mapping) else None
        if not isinstance(granter, Mapping) or not self.pins.is_pinned(granter):
            raise VaultStateError("escrow grant signer is not a pinned vault identity")
        sealed = self._b64(grant.get("sealed_private_key"), "escrow_grant.sealed_private_key")
        version_key = self._b64(version.get("public_key"), "version.public_key")
        message = crypto.grant_message(
            str(vault["vault_id"]), str(vault["scope"]), _positive_int(version.get("version"), "version.version"), version_key,
            0, escrow_id, crypto.sha256(escrow_public), sealed, str(granter_id),
        )
        if not crypto.verify(self._b64(granter.get("sig_public_key"), "granter.sig_public_key"), message,
                             self._b64(grant.get("signature"), "escrow_grant.signature")):
            raise VaultStateError("escrow grant signature is invalid")
        return crypto.open_grant(sealed, escrow_public, escrow_secret, version_key)

    async def resolve_ssh(self, instance: Mapping[str, Any]) -> VaultSshLease | None:
        """Resolve CA first, then a verified native binding into an agent lease."""
        binding = instance.get("credential_binding")
        requires_native = (
            isinstance(binding, Mapping)
            and binding.get("source") == "servonaut_vault"
        )
        # Native status, CA issuance, and personal-binding lookups are all
        # device-signed operations.  An ordinary Bitwarden/local target must
        # not try one of them merely because the Vault runtime is available:
        # without unlocked custody there is no native credential to verify,
        # so return to the resolver chain.  A supplied native binding is the
        # exception; it is authenticated configuration and must fail closed.
        if self.store.identity is None:
            if requires_native:
                raise VaultIdentityMissingError(
                    "native Vault SSH binding requires an unlocked Team Vault identity"
                )
            return None
        # A personal binding exists only for targets the service can address
        # (cloud instances and named custom servers). Anything else keeps the
        # resolver's established local-key path; a missing binding (404) does
        # too. An explicit native binding remains an authenticated instruction
        # and is allowed to fail closed below.
        if not requires_native and instance.get("is_shared") is not True:
            try:
                instance_target(instance)
            except ValueError:
                return None
        ca_lease = await self._resolve_ca_ssh(instance)
        if ca_lease is not None:
            return ca_lease
        binding, target = await self._credential_binding(instance)
        if not isinstance(binding, Mapping) or binding.get("source") != "servonaut_vault":
            return None
        vault_id, item_id = binding.get("vault_id"), binding.get("vault_item_id")
        if not isinstance(vault_id, str) or not isinstance(item_id, str):
            raise VaultStateError("native credential binding is malformed")
        hostname, port = self.ssh_destination(instance)
        if not isinstance(hostname, str) or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise VaultStateError("bound server has no valid hostname or port")
        own = instance.get("is_shared") is not True
        try:
            vault = await self.vaults.get_vault(vault_id)
        except APIError as exc:
            # A user's personal vault does not refuse its owner, so an unreadable vault of an own-server binding is a team vault.
            if own and await self._own_binding_lost(instance, exc):
                return None
            raise
        try:
            verified = self.bindings.verify_binding(binding, vault, target=target, hostname=hostname, port=port)
        except BindingDestinationChangedError as exc:
            raise VaultUserError(SERVER_MOVED_SINCE_BINDING) from exc
        pins = tuple(verified.get("host_keys", ()))
        if not pins:
            raise VaultStateError("native SSH binding has no verified host pins")
        try:
            item = await self.items.get_item(vault_id, item_id)
        except APIError as exc:
            if own and vault.get("kind") != "personal" and await self._own_binding_lost(instance, exc):
                return None
            raise
        payload = self.items.read_item(vault, item)
        private = bytearray(payload["private_key_openssh"].encode("utf-8"))
        public_key = crypto.openssh_public_key_from_private(private)
        agent = PrivateSshAgent.start()
        known_hosts: Path | None = None
        identity_file: Path | None = None
        try:
            try:
                agent.add_private_key(bytes(private), ttl_seconds=self.agent_key_ttl_seconds)
            finally:
                for index in range(len(private)):
                    private[index] = 0
            known_hosts = self._write_known_hosts(hostname, pins, port=port)
            identity_file = self._write_identity_file(public_key)
            lease = VaultSshLease("vault", str(agent.socket_path), None, str(known_hosts), str(verified["login_user"]), pins, public_key, str(identity_file), vault_id, item_id, dict(verified), agent, hostname, port)
            self._leases.append(lease)
            return lease
        except BaseException:
            agent.close()
            for path in (identity_file, known_hosts):
                if path is not None:
                    path.unlink(missing_ok=True)
            raise

    def ssh_destination(self, instance: Mapping[str, Any]) -> tuple[Any, Any]:
        """``(host, port)`` SSH connects to for *instance*: what a binding pins.

        Shared servers and custom servers name their host. A cloud server is
        reached as its connection rule says, so one behind a bastion is pinned
        under the private address SSH actually opens, not its public one.
        """
        hostname = instance.get("hostname") or instance.get("host")
        if not hostname and self.connection_service is not None:
            row = dict(instance)
            hostname = self.connection_service.get_target_host(row, self.connection_service.resolve_profile(row))
        return hostname or instance.get("public_ip"), instance.get("port") or 22

    def ssh_login(self, instance: Mapping[str, Any]) -> str | None:
        """The login SSH would use for *instance* without a binding, if known."""
        return self.ssh_login_source(instance)[0]

    def ssh_login_source(self, instance: Mapping[str, Any]) -> tuple[str | None, str | None]:
        """``(login, source)``: :meth:`ssh_login` and where it comes from.

        The source is one of the ``LOGIN_FROM_*`` values of
        :mod:`.auto_bind`; both are None when no login is known.
        """
        from .auto_bind import LOGIN_FROM_ACCOUNT, LOGIN_FROM_DEFAULT, LOGIN_FROM_RULE, LOGIN_FROM_SERVER

        login = instance.get("login_user") or instance.get("username")
        if isinstance(login, str) and login:
            return login, LOGIN_FROM_SERVER
        if self.connection_service is None or self.ssh_service is None:
            return None, None
        from servonaut.services.connection_service import server_connection

        route = server_connection(
            dict(instance), self.connection_service, self.ssh_service,
            getattr(self.config, "default_username", None) or "",
        )
        username = route.get("username")
        if not isinstance(username, str) or not username:
            return None, None
        profile = route.get("profile")
        if profile is not None and getattr(profile, "username", None) == username:
            return username, LOGIN_FROM_RULE
        if instance.get("is_ovh"):
            return username, LOGIN_FROM_ACCOUNT
        # The configured default username, or the built-in ``root``.
        return username, LOGIN_FROM_DEFAULT

    def records_new_host_keys(self) -> bool:
        """True when a first connection records a server's host key (``accept-new``)."""
        if self.connection_service is None:
            return False
        from servonaut.services.host_key_recording import records_new_host_keys

        return records_new_host_keys(self.connection_service)

    async def visit_for_host_key(
        self,
        instance: Mapping[str, Any],
        *,
        login: str | None = None,
        known_hosts_path: Path | str | None = None,
    ) -> str | None:
        """Connect to *instance* once so its host key is recorded; why not, if it failed."""
        if self.connection_service is None or self.ssh_service is None:
            return "Servonaut cannot open SSH connections here."
        from servonaut.services.host_key_recording import visit_for_host_key, visit_timeout

        kwargs: dict[str, Any] = {}
        if known_hosts_path is not None:
            kwargs["known_hosts_path"] = known_hosts_path
        return await visit_for_host_key(
            instance, self.connection_service, self.ssh_service,
            login or self.ssh_login(instance) or getattr(self.config, "default_username", None) or "",
            timeout=visit_timeout(getattr(self.config, "ssh", None)),
            **kwargs,
        )

    async def personal_binding(
        self, instance: Mapping[str, Any], *, fresh: bool = False,
    ) -> Mapping[str, Any] | None:
        """The signed binding stored for one of the user's own servers, if any.

        An answer read within ``vault.binding_read_cache_seconds`` is reused
        unless *fresh*.

        Raises:
            BindingReadsPaused: the service refused binding reads (rate limit
                or sign-in) and they are paused for now.
        """
        binding, _ = await self._personal_binding(*instance_target(instance), fresh=fresh)
        return binding

    async def credential_team(self, instance: Mapping[str, Any]) -> str | None:
        """The slug of the team whose vault holds the key an own server connects with.

        A server of the user's own can be bound to a key in a team vault the
        user administers; :meth:`resolve_ssh` then connects with that team's
        key. None for any other server: a shared one (its team's rules apply
        already), one without a native binding, or one bound to a personal
        vault key. '' for a team vault that does not name its team. Decides
        as :meth:`resolve_ssh` does: a locked vault resolves no native key.

        None also when the vault refuses the read (403/404) and a fresh
        binding read shows the binding is gone (see :meth:`take_lost_team_key`).

        Raises:
            Exception: the binding or its vault could not be read and the
                binding still stands; the caller must not take the key for a
                personal one.
        """
        if instance.get("is_shared") is True or self.store.identity is None:
            return None
        try:
            target = instance_target(instance)
        except ValueError:
            return None
        binding, _ = await self._personal_binding(*target)
        if not isinstance(binding, Mapping) or binding.get("source") != "servonaut_vault":
            return None
        vault_id = binding.get("vault_id")
        if not isinstance(vault_id, str) or not vault_id:
            raise VaultStateError("native credential binding is malformed")
        try:
            vault = await self.vaults.get_vault(vault_id)
        except APIError as exc:
            if await self._own_binding_lost(instance, exc):
                return None
            raise
        if vault.get("kind") == "personal":
            return None
        team = vault.get("team") if isinstance(vault.get("team"), Mapping) else {}
        slug = team.get("slug")
        return slug if isinstance(slug, str) else ""

    async def _own_binding_lost(self, instance: Mapping[str, Any], exc: APIError) -> bool:
        """Whether an own server's remembered binding is gone, after the service refused its vault or key.

        Only a remembered answer (see ``vault.binding_read_cache_seconds``)
        gets here: a fresh read of a removed binding is already "no binding",
        and that server simply connects as an unbound one, without a notice.
        A user moved from admin to member still reads the vault, so their
        removed binding is never explained either; it only stops resolving.
        """
        if exc.status not in (403, 404):
            return False
        provider, instance_id = instance_target(instance)
        self._forget_personal_binding(provider, instance_id)
        try:
            binding, _ = await self._personal_binding(provider, instance_id, fresh=True)
        except Exception:
            return False
        if isinstance(binding, Mapping):
            return False
        key = self._lost_team_key(provider, instance_id)
        if key is None:
            return False
        self._lost_team_keys.add(key)
        logger.info(
            "A server's vault key binding is gone: its team vault no longer lets this account use it; connecting without it"
        )
        return True

    def take_lost_team_key(self, instance: Mapping[str, Any]) -> bool:
        """Whether this server's vault key binding was just found gone because its team vault refused the read; answers True once per loss."""
        try:
            key = self._lost_team_key(*instance_target(instance))
        except ValueError:
            return False
        if key is not None and key in self._lost_team_keys:
            self._lost_team_keys.discard(key)
            return True
        return False

    def _lost_team_key(self, provider: str, instance_id: str) -> tuple[str, str, str] | None:
        """The key a lost binding is remembered under: per signing device, like the binding reads."""
        if self.store.identity is None:
            return None
        return (self.store.signer().device_id, provider, instance_id)

    def _discard_lost_team_key(self, provider: str, instance_id: str) -> None:
        """A binding read or written since: an earlier loss no longer describes the server."""
        key = self._lost_team_key(provider, instance_id)
        if key is not None:
            self._lost_team_keys.discard(key)

    async def _credential_binding(
        self, instance: Mapping[str, Any],
    ) -> tuple[Mapping[str, Any] | None, str]:
        """Read the authoritative binding, including personal instances.

        Personal inventory responses do not carry credential bindings.  Fetch
        their signed endpoint after validating route components locally so an
        arbitrary provider/id cannot affect the request path.
        """
        if instance.get("is_shared") is True:
            server_id = instance.get("id") or instance.get("shared_server_id")
            if not isinstance(server_id, str) or not server_id:
                raise VaultStateError("shared server has no canonical id")
            return instance.get("credential_binding") if isinstance(instance.get("credential_binding"), Mapping) else None, f"shared_server:{server_id}"
        return await self._personal_binding(*instance_target(instance))

    async def _personal_binding(
        self, provider: str, instance_id: str, *, fresh: bool = False,
    ) -> tuple[Mapping[str, Any] | None, str]:
        """The signed personal binding for already-validated route keys (see :meth:`personal_binding`)."""
        device = self.store.signer()
        binding = await self.binding_reads.read(
            (device.device_id, provider, instance_id),
            lambda: self._get_personal_binding(provider, instance_id, device),
            fresh=fresh,
        )
        if isinstance(binding, Mapping):
            self._lost_team_keys.discard((device.device_id, provider, instance_id))
        return binding, f"instance:{provider}:{instance_id}"

    def _forget_personal_binding(self, provider: str, instance_id: str) -> None:
        if self.store.identity is not None:
            self.binding_reads.forget((self.store.signer().device_id, provider, instance_id))

    async def _get_personal_binding(
        self, provider: str, instance_id: str, device: Any,
    ) -> Mapping[str, Any] | None:
        """GET the signed personal binding; None when none is bound (404)."""
        path = f"/api/v1/me/instances/{provider}/{instance_id}/credential-binding"
        try:
            response = await self.api.request_signed("GET", path, json={}, device=device)
        except APIError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(response, Mapping):
            raise VaultStateError("personal credential binding response is malformed")
        candidate = response.get("credential_binding", response)
        if candidate is None:
            return None
        if not isinstance(candidate, Mapping):
            raise VaultStateError("personal credential binding response is malformed")
        return candidate

    async def resolve_relay_target(self, identifier: str) -> dict[str, Any] | None:
        """Find a shared-server target for relay commands after local lookup.

        Relay code calls this only when its ordinary provider directory did
        not find a target.  The result carries the canonical team and server
        identifiers required by certificate/native-binding resolution.
        *identifier* is the server's id, its name, or ``<team>/<name>`` (the
        reference ``list_instances`` gives it).
        """
        if not isinstance(identifier, str) or not identifier:
            return None
        matches: list[dict[str, Any]] = []
        for team in await self.teams.list_teams():
            if not isinstance(team, Mapping):
                continue
            slug = team.get("slug")
            if not isinstance(slug, str):
                continue
            for server in await self.teams.list_shared_servers(slug):
                if not isinstance(server, Mapping):
                    continue
                name = str(server.get("name", ""))
                if identifier not in {str(server.get("id", "")), name, f"{slug}/{name}"}:
                    continue
                matches.append({
                    **server, "is_shared": True, "team_slug": slug, "team_id": team_id_text(team),
                    # What the caller's agents may do there follows the
                    # caller's role in the team (see team_rules).
                    "team_name": team.get("name") if isinstance(team.get("name"), str) else "",
                    "team_role": team.get("role") if isinstance(team.get("role"), str) else "",
                })
        if len(matches) > 1:
            raise ValueError("relay target is ambiguous; use the canonical server id")
        return matches[0] if matches else None

    async def _resolve_ca_ssh(
        self, instance: Mapping[str, Any], *, purpose: str = "interactive", require_enrolled: bool = True,
        fresh: bool = False,
    ) -> VaultSshLease | None:
        """Issue a pinned, short-lived certificate for an enrolled shared server.

        The shared row's ``ssh_ca`` says whether the host is enrolled; the CA's
        login map lists every team server, enrolled or not. Rows from servers
        that predate the field fall back to the login map. Only the enrollment
        proof (``require_enrolled=False``) targets a host mid-enrollment.
        """
        if instance.get("is_shared") is not True:
            return None
        if require_enrolled and "ssh_ca" in instance:
            ca_row = instance.get("ssh_ca")
            if not (isinstance(ca_row, Mapping) and ca_row.get("enrolled") is True):
                return None
        team = instance.get("team_slug")
        server_id = instance.get("id") or instance.get("shared_server_id")
        if not isinstance(team, str) or not isinstance(server_id, str):
            return None
        client = self._ca(team)
        status = await client.get_status()
        if not status.enabled or status.host_ca_public_key is None:
            return None
        logins = status.logins_by_server.get(server_id)
        if not logins:
            return None
        hostname = instance.get("hostname") or instance.get("host") or instance.get("public_ip")
        if not isinstance(hostname, str) or not hostname:
            raise VaultStateError("enrolled server has no valid hostname")
        # A shared row without a login carries "" rather than leaving the key out.
        requested_login = instance.get("login_user") or instance.get("username") or None
        if requested_login is None:
            if len(logins) != 1:
                raise VaultUserError(
                    "the team's SSH certificates allow several logins on this server, "
                    "and the team's record of it names none to use"
                )
            login = logins[0]
        else:
            login = str(requested_login)
            if login not in logins:
                raise VaultUserError(
                    "the login set for this server is not one the team's SSH certificates allow on it"
                )
        # The enrollment proof always uses its own certificate, so it proves the
        # current CA and policy and the issuance log ties a proof to each job.
        certificate = None if fresh else client.load_cached_certificate([server_id], purpose=purpose, status=status)
        if certificate is None:
            device_key = await client.register_device_key()
            certificate = await client.issue_certificate([server_id], purpose=purpose)
        else:
            renewed = await client.renew_if_due(certificate, [server_id], purpose=purpose)
            certificate = renewed or certificate
            device_key = client.ensure_device_ssh_key()
        agent = PrivateSshAgent.start()
        identity_file: Path | None = None
        lease_certificate: Path | None = None
        try:
            private = bytearray(device_key.private_key)
            try:
                agent.add_private_key(private, ttl_seconds=self.agent_key_ttl_seconds)
            finally:
                for index in range(len(private)):
                    private[index] = 0
            public_key = crypto.openssh_public_key_from_private(device_key.private_key)
            if crypto.ssh_public_fingerprint(public_key) != crypto.ssh_public_fingerprint(device_key.public_key):
                raise VaultStateError("CA device key public identity does not match its private key")
            # CA access is independently anchored by the pinned Team host
            # CA.  Do not copy an inventory binding's host keys into a CA
            # lease: that untrusted payload has not passed binding signature,
            # current-admin, and destination verification here.
            binding_pins: tuple[str, ...] = ()
            binding: Mapping[str, Any] | None = None
            port = instance.get("port", 22)
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise VaultStateError("enrolled server has no valid SSH port")
            known_host = hostname if port == 22 else f"[{hostname}]:{port}"
            known_hosts = TeamKnownHosts().write(team, status.host_ca_public_key, [known_host], binding_pins)
            identity_file = self._write_identity_file(public_key)
            lease_certificate = self._write_lease_certificate(certificate.certificate_path)
            lease = VaultSshLease(
                "ca", str(agent.socket_path), str(lease_certificate), str(known_hosts),
                login, binding_pins, public_key, str(identity_file), None, None,
                None, agent, hostname, port,
            )
            self._leases.append(lease)
            return lease
        except BaseException:
            agent.close()
            if identity_file is not None:
                identity_file.unlink(missing_ok=True)
            if lease_certificate is not None:
                lease_certificate.unlink(missing_ok=True)
            raise

    def _write_known_hosts(self, hostname: str, pins: Sequence[str], *, port: int = 22) -> Path:
        """Create a lease-owned native-pin file under a private real directory."""
        if (not isinstance(hostname, str) or not hostname or hostname != hostname.strip()
                or any(character.isspace() for character in hostname)
                or any(character in hostname for character in "*!?[]")):
            raise VaultStateError("native SSH hostname is unsafe for known_hosts")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise VaultStateError("native SSH port is invalid for known_hosts")
        directory = self._vault_known_hosts_directory()
        self._ensure_private_directory(directory, "native known_hosts")
        host_field = hostname if port == 22 else f"[{hostname}]:{port}"
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=".vault-", suffix=".tmp")
        target = directory / ("vault-" + uuid.uuid4().hex)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                for pin in pins:
                    handle.write(f"{host_field} {pin}\n")
                handle.flush(); os.fsync(handle.fileno())
            os.replace(temporary, target); os.chmod(target, 0o600)
            self._assert_private_file(target, "native known_hosts")
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        return target

    @staticmethod
    def _vault_known_hosts_directory() -> Path:
        return Path.home() / ".servonaut" / "known_hosts.d"

    @staticmethod
    def _ensure_private_directory(directory: Path, label: str) -> None:
        """Create private path components without following a hostile link."""
        missing: list[Path] = []
        current = directory
        while True:
            try:
                current.lstat()
                break
            except FileNotFoundError:
                missing.append(current)
                current = current.parent
            except OSError as exc:
                raise VaultStateError(f"could not inspect {label} directory") from exc
        VaultCommandService._assert_private_directory(current, label, allow_home=current == Path.home())
        for path in reversed(missing):
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            VaultCommandService._assert_private_directory(path, label)
        VaultCommandService._assert_private_directory(directory, label)

    @staticmethod
    def _assert_private_directory(path: Path, label: str, *, allow_home: bool = False) -> None:
        try:
            info = path.lstat()
        except OSError as exc:
            raise VaultStateError(f"could not inspect {label} directory") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise VaultStateError(f"{label} directory is not a real directory")
        if info.st_uid != os.getuid() or (not allow_home and info.st_mode & 0o077):
            raise VaultStateError(f"{label} directory has unsafe ownership or permissions")

    @staticmethod
    def _assert_private_file(path: Path, label: str) -> None:
        try:
            info = path.lstat()
        except OSError as exc:
            raise VaultStateError(f"could not inspect {label} file") from exc
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise VaultStateError(f"{label} file is not a regular file")
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise VaultStateError(f"{label} file has unsafe ownership or permissions")

    def _write_identity_file(self, public_key: str) -> Path:
        """Persist a lease-scoped public identity for OpenSSH agent selection."""
        try:
            from cryptography.hazmat.primitives.serialization import (
                Encoding, PublicFormat, load_ssh_public_key,
            )

            parsed = load_ssh_public_key(public_key.encode("ascii"))
            canonical = parsed.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
        except Exception as exc:
            raise VaultStateError("SSH agent public identity is invalid") from exc
        directory = Path.home() / ".servonaut" / "agent-public"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=".agent-", suffix=".tmp")
        target = directory / f"agent-{uuid.uuid4().hex}.pub"
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(canonical + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
            os.chmod(target, 0o600)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        return target

    def _write_lease_certificate(self, cached_certificate: Path) -> Path:
        """Copy a public certificate for one lease without deleting the cache on close."""
        try:
            contents = cached_certificate.read_bytes()
        except OSError as exc:
            raise VaultStateError("cached SSH certificate is unavailable") from exc
        directory = Path.home() / ".servonaut" / "agent-public"
        self._ensure_private_directory(directory, "agent public")
        fd, temporary = tempfile.mkstemp(dir=directory, prefix=".certificate-", suffix=".tmp")
        target = directory / f"certificate-{uuid.uuid4().hex}.pub"
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(contents)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, target)
            os.chmod(target, 0o600)
            self._assert_private_file(target, "agent public")
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
        return target

    def close(self) -> None:
        for lease in tuple(self._leases):
            lease.close()
        self._leases.clear()
        self.identity.discard_pending_device()
        self._drop_waiting_reset()
        # ``IdentityStore.wipe`` removes durable custody. Normal runtime
        # shutdown only clears decrypted process memory.
        self.store.lock()

    def _ca(self, team: str) -> CertificateAuthorityClient:
        identity = self.store.identity
        if identity is None:
            raise VaultUserError(_missing_identity_reason(self.store))
        return CertificateAuthorityClient(self.api, team, identity.device, identity.device.device_id, self.store)

    async def ca_status(self, *, team: str) -> dict[str, Any]:
        return (await self._ca(team).get_status()).to_dict()

    async def ca_server_names(self, *, team: str) -> dict[str, str]:
        """Shared server names by id; empty when they can't be read."""
        return await self._team_server_names(team)

    async def ca_enable(self, *, team: str) -> dict[str, Any]:
        return (await self._ca(team).enable()).to_dict()

    async def ca_policy(self, *, team: str, policy: Mapping[str, Any] | None) -> dict[str, Any]:
        client = self._ca(team)
        if policy is None:
            return (await client.get_status()).to_dict()
        status, hosts_needing_refresh = await client.update_policy(policy)
        return {**status.to_dict(), "hosts_needing_refresh": hosts_needing_refresh}

    async def ca_revoke(self, *, team: str, serial: int, note: str | None = None) -> dict[str, Any]:
        response = await self._ca(team).revoke_certificate(serial, note=note)
        certificate = response.get("certificate") if isinstance(response, Mapping) else None
        if not isinstance(certificate, Mapping) or certificate.get("serial") != serial:
            raise VaultStateError("certificate revoke response does not describe the requested serial")
        return {
            "serial": serial,
            "cert_type": certificate.get("cert_type"),
            "key_id": certificate.get("key_id"),
            "revoked_at": certificate.get("revoked_at"),
            "krl_version": response.get("krl_version"),
        }

    async def ca_certificate_summary(self, *, team: str, serial: int) -> dict[str, Any] | None:
        """Look up holder metadata for issued certificate *serial* from the team's CA log."""
        try:
            async with contextlib.aclosing(self._issued_rows(team)) as rows:
                async for row in rows:
                    try:
                        row_serial = int(row.get("serial"))
                    except (TypeError, ValueError):
                        continue
                    if row_serial == int(serial):
                        principals = row.get("principals")
                        return {
                            "serial": row_serial,
                            "key_id": str(row.get("key_id") or ""),
                            "principals": [str(p) for p in principals] if isinstance(principals, Sequence) and not isinstance(principals, str) else [],
                            "user_id": row.get("user_id"),
                            "cert_type": row.get("cert_type"),
                        }
                    if row_serial > int(serial):
                        return None
        except VaultStateError:
            return None
        return None

    async def ca_certificates(self, *, team: str, include_all: bool = False) -> dict[str, Any]:
        """The team's issued SSH certificates, newest first, naming each holder.

        By default only the ones a revoke still acts on: user certificates that
        have neither expired nor been revoked. *include_all* lists every entry
        of the issued log.
        """
        now = datetime_module.datetime.now(datetime_module.timezone.utc)
        entries = []
        async for row in self._issued_rows(team):
            entry = certificate_entry(row, now)
            if entry is not None and (include_all or is_revocable(entry)):
                entries.append(entry)
        entries.reverse()
        users = [entry for entry in entries if entry["cert_type"] == "user"]
        members = await self._team_member_names(team) if users else {}
        servers = await self._team_server_names(team) if users else {}
        for entry in entries:
            user_id = entry.get("user_id")
            entry["member"] = members.get(str(user_id)) if user_id is not None else None
            if entry["cert_type"] == "user":
                entry["logins"] = login_labels(entry["principals"], servers)
        return {"team": team, "include_all": include_all, "certificates": entries}

    async def _issued_rows(self, team: str) -> AsyncIterator[Mapping[str, Any]]:
        """Every row of the team's issued-certificate log, oldest first."""
        from urllib.parse import urlencode

        cursor: str | None = None
        seen: set[str] = set()
        while True:
            query: dict[str, str] = {"limit": "500"}
            if cursor:
                query["cursor"] = cursor
            page = await self.api.get(f"/api/v1/teams/{team}/ssh-ca/issued?{urlencode(query)}")
            rows = page.get("data") if isinstance(page, Mapping) else None
            if not isinstance(rows, list):
                raise VaultStateError("the issued certificate log has an invalid shape")
            for row in rows:
                if isinstance(row, Mapping):
                    yield row
            meta = page.get("meta") if isinstance(page, Mapping) else None
            next_cursor = meta.get("next_cursor") if isinstance(meta, Mapping) else None
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen:
                return
            seen.add(next_cursor)
            cursor = next_cursor

    async def _team_member_names(self, team: str) -> dict[str, str]:
        """Member emails by user id; empty when the team cannot be read (names are a courtesy)."""
        try:
            detail = await self.teams.get_team(team)
        except APIError as exc:
            logger.info("Team members unavailable for certificate holders (%s)", exc.status)
            return {}
        return member_names(detail) if isinstance(detail, Mapping) else {}

    async def _team_server_names(self, team: str) -> dict[str, str]:
        """Shared server names by id; empty when they cannot be read (names are a courtesy)."""
        try:
            servers = await self.teams.list_shared_servers(team)
        except APIError as exc:
            logger.info("Team servers unavailable for certificate logins (%s)", exc.status)
            return {}
        return server_names(servers) if isinstance(servers, list) else {}

    async def ca_audit(self, *, team: str) -> dict[str, Any]:
        anchored = self.state.load().get("ca_audit_heads", {}).get(team)
        if anchored is not None and not isinstance(anchored, str):
            raise VaultStateError("stored CA audit anchor is malformed")
        report = await self._ca(team).audit_issuance(expected_head=anchored, team_id=await self._team_id(team))
        self.state.record_ca_audit_head(team, report.head_hash, expected=anchored)
        return report.to_dict()

    async def ca_hosts(self, *, team: str) -> dict[str, Any]:
        """Read pinned CA host state so callers can show refresh/KRL drift."""
        status = await self._ca(team).get_status()
        response = await self.api.request_signed(
            "GET", f"/api/v1/teams/{team}/ssh-ca/hosts", device=self.store.signer(),
            timeout=self.config.vault.request_timeout_seconds,
        )
        hosts = response.get("data", response) if isinstance(response, Mapping) else None
        if not isinstance(hosts, list):
            raise VaultStateError("CA host status response is malformed")
        current_krl = status.krl_version
        normalized: list[dict[str, Any]] = []
        for entry in hosts:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("server_id"), str):
                raise VaultStateError("CA host status entry is malformed")
            delivered = entry.get("krl_version_delivered")
            if delivered is not None and (isinstance(delivered, bool) or not isinstance(delivered, int) or delivered < 0):
                raise VaultStateError("CA host KRL version is malformed")
            row = dict(entry)
            row["krl_drift"] = current_krl is not None and (delivered is None or delivered < current_krl)
            normalized.append(row)
        return {"krl_version": current_krl, "hosts": normalized}

    async def ca_enroll(
        self, *, team: str, server: str, break_glass_item_id: str | None,
        confirmation: Callable[[Mapping[str, Any]], str | Awaitable[str]], kind: str = "enroll",
    ) -> dict[str, Any]:
        """Run a confirmed, versioned CA enrollment through an injected transport."""
        client = self._ca(team)
        status = await client.get_status()  # pin CA keys before any remote host write
        shared = await self._shared_server(team, server)
        server_id = str(shared["id"])
        enrollment_id, resumed = await self._open_enrollment(client, server_id, kind, break_glass_item_id)
        try:
            fetched = await client.get_enrollment(enrollment_id)
        except APIError as exc:
            # Only the job's executor may read it; anyone else gets a 404.
            if resumed and exc.status == 404:
                raise VaultUserError(
                    "this server already has an open SSH certificate job that another owner or admin "
                    "started; it runs from their Servonaut, or cancel it in the web app"
                ) from exc
            raise
        params = _job_params(fetched)
        self._check_job(
            params, kind=kind, server_id=server_id, break_glass_item_id=break_glass_item_id, resumed=resumed,
        )
        self._validate_enrollment_ca_keys(params, status)
        params = await self._fill_break_glass(team, params)
        confirmed = confirmation({
            "hostname": params.get("server", {}).get("hostname"), "params": params, "kind": kind,
            "user_ca_roles": status.user_ca_roles,
        })
        if hasattr(confirmed, "__await__"):
            confirmed = await confirmed
        if confirmed != params.get("server", {}).get("hostname"):
            raise ValueError("host name confirmation did not match")
        try:
            claimed = await client.claim_enrollment(enrollment_id)
        except APIError as exc:
            raise _closed_job_error(exc) or exc
        try:
            outcome = await self._execute_claimed_enrollment(
                client, status, shared, team, enrollment_id, fetched, claimed, params, confirmed,
            )
            return {**outcome, "resumed": resumed}
        except BaseException as exc:
            # A claimed job stays open until its executor reports; always report.
            failure = EnrollmentResult("failed", (), _enrollment_error_code(exc)).to_dict()
            try:
                await client.report_enrollment_result(enrollment_id, failure)
            except Exception:
                logger.warning("Could not report the failed SSH CA enrollment %s", enrollment_id)
            raise

    @staticmethod
    async def _open_enrollment(
        client: Any, server_id: str, kind: str, break_glass_item_id: str | None,
    ) -> tuple[str, bool]:
        """The job to carry out: a new one, or the open one the service names.

        Jobs created on the web (a Refresh, or a CA rollover's refresh of every
        host) wait for their executor's CLI; asking for the same work again
        carries that job out instead of failing on it.
        """
        try:
            created = await client.create_enrollment(server_id, kind, break_glass_item_id=break_glass_item_id)
        except APIError as exc:
            details = exc.details if isinstance(exc.details, Mapping) else {}
            open_id = details.get("enrollment_id")
            if exc.status == 409 and exc.code == "enrollment_in_progress" and isinstance(open_id, str):
                return open_id, True
            raise
        enrollment_id = created.get("enrollment_id") or created.get("id")
        if not isinstance(enrollment_id, str):
            raise RuntimeError("CA enrollment response did not include an id")
        return enrollment_id, False

    @staticmethod
    def _check_job(
        params: Mapping[str, Any], *, kind: str, server_id: str, break_glass_item_id: str | None, resumed: bool,
    ) -> None:
        """Carry out a job only when it is the work the user asked for, still open."""
        server = params.get("server")
        if not isinstance(server, Mapping) or server.get("id") != server_id:
            raise VaultStateError("the SSH CA job belongs to another server")
        open_kind = params.get("kind")
        if open_kind not in _ENROLLMENT_KINDS:
            raise VaultStateError("the SSH CA job has an invalid kind")
        if open_kind != kind:
            if not resumed:
                raise VaultStateError("the SSH CA job is not the kind that was requested")
            raise VaultUserError(
                f"this server already has an open SSH certificate {open_kind} job; carry it out with "
                f"`servonaut ca {open_kind}`, or cancel it in the web app first"
            )
        job_status = params.get("status")
        if job_status is not None and job_status != "requested":
            raise _closed_job_error(job_status=job_status) or VaultStateError("the SSH CA job is not open")
        spec = params.get("break_glass")
        job_item = spec.get("item_id") if isinstance(spec, Mapping) else None
        if spec is not None and not isinstance(spec, Mapping):
            raise VaultStateError("the SSH CA job has an invalid break-glass key")
        if break_glass_item_id is None:
            # A job created on the web may carry the owner's break-glass key; the
            # confirmation shows it. A job created here asked for none.
            if job_item is not None and not resumed:
                raise VaultStateError("the SSH CA job added a break-glass key that was not requested")
            return
        if job_item == break_glass_item_id:
            return
        if not resumed:
            raise VaultStateError("the SSH CA job uses a different break-glass key than requested")
        raise VaultUserError(
            "the open enroll job for this server has no break-glass key; cancel it in the web app to start one with a key"
            if job_item is None else
            "the open enroll job for this server uses a different break-glass key; cancel it in the web app to start a new one"
        )

    async def ca_jobs(self, *, team: str) -> dict[str, Any]:
        """Open SSH CA jobs this user carries out, with the command for each."""
        rows = await self._ca(team).list_enrollments(status="requested")
        me = str(await self._user_id())
        names = {
            str(server.get("id")): str(server.get("name") or server.get("id"))
            for server in await self.teams.list_shared_servers(team)
        }
        jobs = []
        for row in rows:
            if str(row.get("executor_user_id")) != me:
                continue
            kind, server_id, enrollment_id = row.get("kind"), row.get("server_id"), row.get("enrollment_id")
            if kind not in _ENROLLMENT_KINDS or not _is_id(server_id) or not _is_id(enrollment_id):
                logger.info("Skipped an SSH CA job this Servonaut version does not recognise")
                continue
            # Names come from whoever shared the server: show them inert, and
            # address the server by its id, which names exactly one server.
            jobs.append({
                "enrollment_id": enrollment_id, "kind": kind, "server_id": server_id,
                "server": terminal_safe(names.get(server_id, server_id)), "team": team,
                "expires_at": row.get("expires_at"),
                "command": f"servonaut ca {kind} {shlex.quote(server_id)} --team {shlex.quote(team)}",
            })
        return {"team": team, "jobs": jobs}

    async def _waiting_enrollments_notice(self, data: Mapping[str, Any]) -> dict[str, Any] | None:
        """One notice for the jobs an ``ssh_ca.enrollment_requested`` hint points at."""
        team, enrollment_id = data.get("team_slug"), data.get("enrollment_id")
        if not isinstance(team, str) or not isinstance(enrollment_id, str):
            return None
        announced = self._announced_enrollments.setdefault(team, set())
        if enrollment_id in announced:
            return None
        jobs = [job for job in (await self.ca_jobs(team=team))["jobs"] if job["enrollment_id"] not in announced]
        if len(announced) > 1000:
            announced.clear()
        if not jobs:
            announced.add(enrollment_id)  # gone already, or not this user's: nothing to say
            return None
        if len(jobs) == 1:
            job = jobs[0]
            message = f"SSH certificate {job['kind']} job waiting for {job['server']}. Run: {job['command']}"
        else:
            message = (
                f"{len(jobs)} SSH certificate jobs are waiting for you in team {team}. "
                f"See them with: servonaut ca jobs --team {shlex.quote(team)}"
            )
        return {"team": team, "jobs": jobs, "message": message}

    async def ca_trust(
        self, *, team: str, confirmation: Callable[[Mapping[str, Any]], bool | Awaitable[bool]],
    ) -> dict[str, Any]:
        """Re-pin a team CA that changed, after the user compared fingerprints."""
        client = self._ca(team)
        status = await client.get_status(enforce_pins=False)
        if not status.enabled or status.user_ca_fingerprint is None or status.host_ca_fingerprint is None:
            raise VaultUserError("SSH certificates are not enabled for this team")
        presented = CaPins(status.user_ca_fingerprint, status.host_ca_fingerprint)
        # Twice: another process may change the pin while the person decides.
        for last_try in (False, True):
            pinned = client.pins.pinned(team)
            summary = {
                "team": team,
                "pinned": None if pinned is None else {
                    "user_ca_fingerprint": pinned.user_ca_fingerprint,
                    "host_ca_fingerprint": pinned.host_ca_fingerprint,
                },
                "presented": {
                    "user_ca_fingerprint": presented.user_ca_fingerprint,
                    "host_ca_fingerprint": presented.host_ca_fingerprint,
                },
            }
            if pinned == presented:
                return {**summary, "changed": False}
            summary["host_ca_changed"] = pinned is not None and pinned.host_ca_fingerprint != presented.host_ca_fingerprint
            accepted = confirmation(summary)
            if hasattr(accepted, "__await__"):
                accepted = await accepted
            if accepted is not True:
                return {**summary, "changed": False, "declined": True}
            try:
                client.pins.replace_after_confirmation(
                    team, presented, replacing=pinned, user_ca_generation=status.user_ca_generation,
                )
            except CaPinMismatchError:
                if last_try:
                    raise
                continue
            break
        return {**summary, "changed": True}

    async def _execute_claimed_enrollment(
        self, client: Any, status: Any, shared: Mapping[str, Any], team: str, enrollment_id: str,
        fetched: Mapping[str, Any], claimed: Mapping[str, Any], params: Mapping[str, Any], confirmed: str,
    ) -> dict[str, Any]:
        claimed_params = claimed.get("params")
        if claimed_params is not None and claimed_params != _job_params(fetched):
            # The user confirmed the fetched job; never run different work.
            raise VaultStateError("the claimed SSH CA job differs from the one you confirmed")
        executor = self._remote_executor(shared, None)

        async def proof_certificate_supplier() -> VaultSshLease:
            lease = await self._resolve_ca_ssh(
                {**shared, "is_shared": True, "team_slug": team}, purpose="automation", require_enrolled=False,
                fresh=True,
            )
            if lease is None:
                raise VaultStateError("SSH CA could not issue the enrollment proof certificate")
            return lease

        setattr(executor, "proof_certificate_supplier", proof_certificate_supplier)
        proof = getattr(executor, "prove_certificate_login", None)
        if not callable(proof):
            raise RuntimeError("configured remote executor cannot prove the SSH certificate login")

        async def request_host_certificate(public_key: str) -> str:
            response = await client.request_host_certificate(enrollment_id, public_key)
            certificate = response.get("host_certificate")
            if not isinstance(certificate, str):
                raise RuntimeError("CA host certificate response is invalid")
            return certificate

        result = await CaEnrollmentExecutor(
            executor, host_ca_public_key=status.host_ca_public_key, team=team,
        ).execute(
            params,
            confirmed_host_name=confirmed,
            request_host_certificate=request_host_certificate,
            prove_certificate_login=proof,
        )
        reported = await client.report_enrollment_result(enrollment_id, result.to_dict())
        return {"enrollment": dict(fetched), "result": result.to_dict(), "reported": reported}

    async def _fill_break_glass(self, team: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """Complete the server's break-glass reference from the decrypted vault item.

        The server only knows the item id and public fingerprint; the key, its
        login and its source networks are inside the encrypted item.
        """
        spec = params.get("break_glass")
        if not isinstance(spec, Mapping):
            return dict(params)
        item_id, expected = spec.get("item_id"), spec.get("public_fingerprint")
        _uuid(item_id, "break_glass.item_id")
        for row in await self.vaults.list_vaults():
            owner_team = row.get("team")
            if row.get("kind") != "team" or not isinstance(owner_team, Mapping) or owner_team.get("slug") != team:
                continue
            vault_id = str(row.get("vault_id"))
            try:
                item = await self.items.get_item(vault_id, str(item_id))
            except APIError as exc:
                if exc.status in {403, 404}:
                    continue
                raise
            if item.get("type") != "break_glass":
                raise VaultUserError("the selected item is not a break-glass key")
            payload = self.items.read_item(await self.vaults.get_vault(vault_id), item)
            public_key = " ".join(str(payload.get("public_key", "")).split()[:2])
            if (not isinstance(expected, str) or payload.get("public_fingerprint") != expected
                    or crypto.ssh_public_fingerprint(public_key) != expected):
                raise VaultUserError("the break-glass key does not match the fingerprint the server named")
            logins = payload.get("logins")
            if not isinstance(logins, list) or "root" not in logins:
                raise VaultUserError("the break-glass key is not for the root login")
            return {**params, "break_glass": {
                "item_id": str(item_id), "public_fingerprint": expected, "public_key": public_key,
                "login": "root", "from_cidrs": normalized_cidrs(payload.get("from_cidrs") or []),
            }}
        raise VaultUserError("the break-glass item was not found in this team's vaults")

    async def _team_id(self, team: str) -> str:
        """The canonical id of the team with this slug (vault and CA hashes bind the id)."""
        try:
            detail = await self.teams.get_team(team)
        except APIError as exc:
            if exc.status in {403, 404}:
                raise VaultUserError(f"team {team!r} was not found among your teams") from exc
            raise
        team_id = detail.get("id") or detail.get("team_id")
        if not isinstance(team_id, str):
            raise RuntimeError("team response did not include a canonical id")
        return team_id

    async def _team_break_glass_fingerprints(self, team: str) -> set[str]:
        """Public fingerprints of the team's live break-glass items (metadata only)."""
        fingerprints: set[str] = set()
        for row in await self.vaults.list_vaults():
            owner_team = row.get("team")
            if row.get("kind") != "team" or not isinstance(owner_team, Mapping) or owner_team.get("slug") != team:
                continue
            listed = await self.items.list_items(str(row.get("vault_id")))
            for item in listed.get("data", []) if isinstance(listed, Mapping) else []:
                fingerprint = item.get("public_fingerprint") if isinstance(item, Mapping) else None
                if item.get("type") == "break_glass" and not item.get("deleted") and isinstance(fingerprint, str):
                    fingerprints.add(fingerprint)
        return fingerprints

    async def ca_break_glass_scan(
        self, *, team: str, servers: Sequence[str] | None = None, since_hours: int = 24,
    ) -> dict[str, Any]:
        """Read enrolled hosts' SSH logs for break-glass logins and report new ones.

        Reports are attestations by this device: the server records them and
        e-mails the team owner. Each event is reported once per device.
        """
        if isinstance(since_hours, bool) or not isinstance(since_hours, int) or not 1 <= since_hours <= 720:
            raise VaultUserError("the scan window must be between 1 and 720 hours")
        from .ca_audit import detect_break_glass_usage

        fingerprints = await self._team_break_glass_fingerprints(team)
        if not fingerprints:
            return {"since_hours": since_hours, "servers": [], "reported": 0,
                    "note": "this team's vaults hold no break-glass key"}
        hosts = [host for host in (await self.ca_hosts(team=team))["hosts"] if host.get("status") == "enrolled"]
        if servers:
            wanted = {str((await self._shared_server(team, selector))["id"]) for selector in servers}
            hosts = [host for host in hosts if host["server_id"] in wanted]
        now = datetime_module.datetime.now(datetime_module.timezone.utc)
        window_start = now - datetime_module.timedelta(hours=since_hours)
        known = set(self.state.load().get("break_glass_reported", []))
        results: list[dict[str, Any]] = []
        new_keys: list[str] = []
        for host in hosts:
            server_id = str(host["server_id"])
            try:
                shared = await self._shared_server(team, server_id)
                log = await self._remote_executor(shared, None).read_auth_log(since_hours)
            except Exception as exc:
                results.append({"server_id": server_id, "status": "failed", "error": vault_failure_reason(exc)})
                continue
            events: dict[str, dict[str, str]] = {}
            for fingerprint in sorted(fingerprints):
                for event in detect_break_glass_usage(server_id, log, fingerprint, now=now):
                    if datetime_module.datetime.fromisoformat(event["observed_at"]) < window_start:
                        continue
                    key = f"{server_id}|{event['observed_at']}|{event.get('source_ip', '')}|{fingerprint}"
                    events.setdefault(key, event)
            reported = 0
            for key, event in events.items():
                if key in known:
                    continue
                await self.api.request_signed(
                    "POST", f"/api/v1/teams/{team}/ssh-ca/break-glass-events", device=self.store.signer(),
                    timeout=self.config.vault.request_timeout_seconds,
                    json={"server_id": server_id, "observed_at": event["observed_at"],
                          "source_ip": event.get("source_ip")},
                )
                known.add(key)
                new_keys.append(key)
                reported += 1
            results.append({"server_id": server_id, "status": "scanned", "events": len(events), "reported": reported})
        outcome = {"since_hours": since_hours, "servers": results, "reported": len(new_keys)}
        if new_keys:
            try:
                self.state.record_break_glass_reports(new_keys)
            except StateLockError:
                # They are sent: failing now would have the person report them again.
                outcome["note"] = BREAK_GLASS_NOT_RECORDED
        return outcome

    async def ca_refresh(
        self, *, team: str, server: str, confirmation: Callable[[Mapping[str, Any]], str | Awaitable[str]],
    ) -> dict[str, Any]:
        return await self.ca_enroll(
            team=team, server=server, break_glass_item_id=None, confirmation=confirmation, kind="refresh"
        )

    async def ca_unenroll(
        self, *, team: str, server: str, confirmation: Callable[[Mapping[str, Any]], str | Awaitable[str]],
    ) -> dict[str, Any]:
        return await self.ca_enroll(
            team=team, server=server, break_glass_item_id=None, confirmation=confirmation, kind="unenroll"
        )

    async def ca_deliver_krl(self, *, team: str, servers: Sequence[str] | None) -> dict[str, Any]:
        """Fetch the team's KRL with its version and digest, then deliver it atomically."""
        selected = self._krl_targets(await self.teams.list_shared_servers(team), servers)
        raw, digest, version = await self._team_krl(team)
        executors = {str(row["id"]): self._remote_executor(row, None) for row in selected}
        report = await deliver_krl(executors, raw, digest, version)
        delivered = await self.api.request_signed(
            "POST", f"/api/v1/teams/{team}/ssh-ca/krl-deliveries",
            json={"krl_version": version, "results": list(report.to_dict()["results"])},
            device=self.store.signer(), timeout=self.config.vault.request_timeout_seconds,
        )
        return {**report.to_dict(), "reported": delivered}

    @staticmethod
    def _krl_targets(members: Sequence[Mapping[str, Any]], servers: Sequence[str] | None) -> list[Mapping[str, Any]]:
        """Enrolled shared servers to deliver to: the named ones (id or name) or all enrolled."""
        def enrolled(row: Mapping[str, Any]) -> bool:
            ca_row = row.get("ssh_ca")
            return isinstance(ca_row, Mapping) and ca_row.get("enrolled") is True

        if not servers:
            selected = [row for row in members if enrolled(row)]
            if not selected:
                raise VaultUserError("this team has no hosts enrolled in its SSH CA")
            return selected
        selected = []
        for selector in servers:
            row = next((row for row in members if selector in {str(row.get("id")), row.get("name")}), None)
            if row is None:
                raise VaultUserError(f"shared server {selector!r} was not found in this team")
            if not enrolled(row):
                raise VaultUserError(f"shared server {selector!r} is not enrolled in the team's SSH CA")
            selected.append(row)
        return selected

    async def _team_krl(self, team: str) -> tuple[bytes, str, int]:
        """The user-certificate KRL with its version and SHA-256 (``GET …/ssh-ca/revocations``)."""
        payload = await self.api.get(f"/api/v1/teams/{team}/ssh-ca/revocations")
        version = payload.get("krl_version") if isinstance(payload, Mapping) else None
        digest = payload.get("sha256") if isinstance(payload, Mapping) else None
        encoded = payload.get("krl") if isinstance(payload, Mapping) else None
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            raise VaultStateError("CA revocation list response has no valid version")
        if not isinstance(digest, str) or not isinstance(encoded, str):
            raise VaultStateError("CA revocation list response is incomplete")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise VaultStateError("CA revocation list is not valid base64") from exc
        return raw, digest, version

    async def _shared_server(self, team: str, server: str) -> Mapping[str, Any]:
        for row in await self.teams.list_shared_servers(team):
            if str(row.get("id")) == server or row.get("name") == server:
                return row
        raise ValueError("shared server was not found in the selected team")

    def _remote_executor(self, server: Mapping[str, Any], lease: VaultSshLease | None) -> Any:
        if self.remote_executor_factory is not None:
            return self.remote_executor_factory(server, lease)
        if self.ssh_service is None or self.connection_service is None or self.ssh_ref_resolver is None:
            raise VaultUserError("no remote executor is configured for SSH CA host changes")
        from .remote_executor import make_remote_executor_factory

        default_username = getattr(self.config, "default_username", "root") or "root"
        factory = make_remote_executor_factory(
            self.ssh_service, self.connection_service, self.ssh_ref_resolver,
            default_username=default_username,
            timeout_seconds=self.config.vault.request_timeout_seconds,
        )
        return factory(server, lease)

    @staticmethod
    def _validate_enrollment_ca_keys(params: Mapping[str, Any], status: Any) -> None:
        """Keep an enrollment response from swapping either pinned CA key."""
        host_key = params.get("host_ca_public_key")
        user_keys = params.get("user_ca_public_keys")
        if not isinstance(host_key, str) or not isinstance(user_keys, Sequence) or not all(isinstance(key, str) for key in user_keys):
            raise VaultStateError("CA enrollment parameters contain invalid CA keys")
        if crypto.ssh_public_fingerprint(host_key) != status.host_ca_fingerprint:
            raise VaultStateError("CA enrollment host CA does not match the pinned team CA")
        # During a rollover a refresh installs the announced next CA beside the
        # active one; both come from the same pinned status read.
        trusted_user_fingerprints = status.trusted_user_ca_fingerprints
        if any(crypto.ssh_public_fingerprint(key) not in trusted_user_fingerprints for key in user_keys):
            raise VaultStateError("CA enrollment user CA does not match a pinned team CA")
