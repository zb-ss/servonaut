"""User-facing failure text for vault and SSH CA surfaces.

Vault failures normally reach the user as their exception class only, so
server text or local key material can never leak into a terminal or toast.
:class:`VaultUserError` is the one exception whose message is shown verbatim:
raise it only with fixed, client-authored text that tells the user what
happened or what to do.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from servonaut.services.api_client import APIError, ClientUpdateRequiredError, VaultFormatRequiredError
from servonaut.services.client_identity import format_update_required_message, get_client_identity
from servonaut.services.retry_after import retry_after_seconds, wait_text
from servonaut.services.version_policy import compare_versions
from servonaut.utils.validation import ValidationError

from .change_record import KeyChange
from .crypto import IntegrityError, UnknownSignerError
from .display import strip_terminal_controls, terminal_safe

NO_ANSWER = "the Servonaut service did not answer"

_SAFE_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SAFE_FIELD = re.compile(r"[a-z][a-z0-9_.-]{0,127}")
_UUID_TEXT = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


class VaultUserError(RuntimeError):
    """A fixed, secret-free message that is safe to show the user as-is."""


class VaultAppUpdateNeeded(VaultUserError):
    """A vault is in a format this version of Servonaut does not open: an update helps."""


class VaultRecoveryNotConfirmed(VaultUserError):
    """Initial setup did not receive valid recovery-key confirmation."""


class StartOverRefused(VaultUserError):
    """Starting over did not happen. ``code`` says why; the message is safe to show.

    A message states that nothing was removed or changed only when that is known:
    not for ``outcome_unknown`` and ``outcome_pending``, and not while an earlier
    request has had no answer.
    """

    def __init__(
        self, code: str, reason: str = "", *, from_service: bool = False,
        earlier_request_unanswered: bool = False, opens_here: bool = True,
    ) -> None:
        if code == "rate_limited":
            reason = reason or wait_text(None)
        self.needs_library = code == "needs_update" and bool(reason)
        template = _NEEDS_LIBRARY if self.needs_library else _START_OVER_REFUSALS.get(code)
        text = (template or _START_OVER_REFUSALS["refused"]).format(reason=reason)
        if earlier_request_unanswered:
            # Nothing about this attempt says what became of the earlier one.
            text = f"{text.removeprefix(_NOTHING_REMOVED)}. {_EARLIER_REQUEST_OPEN}"
        super().__init__(text)
        self.code = code
        self._reason = reason
        # True when the service said no, rather than a check on this computer.
        self.from_service = from_service
        # For "can still open": False when no grant is listed for this identity.
        self.opens_here = opens_here
        self.earlier_request_unanswered = earlier_request_unanswered

    def while_earlier_unanswered(self) -> StartOverRefused:
        """The same refusal, said while an earlier request without an answer is open."""
        if self.code in ("outcome_pending", "outcome_unknown"):
            return self
        return StartOverRefused(
            self.code, self._reason, from_service=self.from_service, earlier_request_unanswered=True,
            opens_here=self.opens_here,
        )


class EarlierRemovalFinished(VaultUserError):
    """A removal whose answer was lost turned out to have happened; ``result`` says which.

    Raised instead of a review, so that no caller goes on as if nothing was removed.
    """

    def __init__(self, result: Any) -> None:
        super().__init__("your old personal vault was already removed; finished on this computer")
        self.result = result


class HostKeysNeeded(VaultUserError):
    """A first vault binding has no host keys to pin.

    The message names no surface's controls: each surface adds its own way
    to supply the keys (command-line flags, or the dialog's buttons).
    *looked_up_trusted_keys* says whether the keys this machine trusts were
    looked up (and none found), or the caller chose neither to pin them nor
    to supply any.
    """

    def __init__(self, *, looked_up_trusted_keys: bool) -> None:
        self.looked_up_trusted_keys = looked_up_trusted_keys
        super().__init__(
            "this machine does not trust a host key for the server yet: connect to it once and check "
            "its fingerprint, or supply verified host keys"
            if looked_up_trusted_keys else
            "the first vault key for a server needs its host keys pinned: pin the ones this machine "
            "trusts, or supply verified host keys"
        )


class VaultDuplicateKey(VaultUserError):
    """The key is already stored (live) in the target vault."""

    def __init__(
        self, *, existing_item_id: str | None = None, existing_name: str | None = None, fingerprint: str = "",
    ) -> None:
        self.existing_item_id = (
            existing_item_id if isinstance(existing_item_id, str) and _UUID_TEXT.fullmatch(existing_item_id) else None
        )
        self.existing_name = (
            terminal_safe(existing_name) if isinstance(existing_name, str) and existing_name else None
        )
        self.fingerprint = terminal_safe(fingerprint)
        super().__init__("this key is already in this vault; nothing was imported")

    def described(self) -> str:
        """Short text for a row or note: where the key already is."""
        if self.existing_name:
            return f"already in this vault as {self.existing_name}"
        return "already in this vault"


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


class VaultKeyInUse(VaultUserError):
    """A key still bound to servers, or whose bindings could not be checked."""

    def __init__(
        self, *, team_servers: list[str], own_servers: list[str], unchecked: list[str],
        other_members: int = 0, other_servers: int = 0, can_unbind: bool = False,
        team_server_ids: Sequence[str] = (), own_targets: Sequence[Sequence[str]] = (),
    ) -> None:
        # Identifiers, never shown: they let a delete compare what it removes with what was reviewed.
        self.team_server_ids = [str(value) for value in team_server_ids]
        self.own_targets = [[str(value) for value in target] for target in own_targets]
        self.team_servers = [terminal_safe(name) for name in team_servers]
        self.own_servers = [terminal_safe(name) for name in own_servers]
        self.unchecked = [terminal_safe(name) for name in unchecked]
        self.other_members = _count(other_members)
        self.other_servers = _count(other_servers)
        self.can_unbind = can_unbind is True
        if self.team_servers or self.own_servers:
            message = "this key is still used by the servers listed: give them another vault key first"
        elif self.other_servers > 0:
            message = (
                "this key is still used by other members' servers: "
                "they must give those servers another vault key first"
            )
        else:
            message = (
                "could not read the saved key assignments from the Servonaut service; "
                "the hosts do not need to be running: retry the service check or use the Vault screen to confirm deletion with unchecked assignments"
            )
        super().__init__(message)

    @property
    def in_use(self) -> bool:
        return bool(self.team_servers or self.own_servers or self.other_servers)

    @classmethod
    def from_usage(cls, usage: Mapping[str, Any]) -> VaultKeyInUse:
        """Build a refusal from the server-usage result shared by CLI and TUI."""
        others = usage.get("other_members")
        others = others if isinstance(others, Mapping) else {}
        return cls(
            team_servers=usage["team_servers"], own_servers=usage["own_servers"], unchecked=usage["unchecked"],
            other_members=others.get("members", 0), other_servers=others.get("servers", 0),
            can_unbind=usage.get("can_unbind") is True,
            team_server_ids=usage.get("team_server_ids") or (), own_targets=usage.get("own_targets") or (),
        )

    def usage(self) -> dict[str, Any]:
        """This refusal in the shape of a usage result, for :meth:`from_usage` and the unbind comparison."""
        return {
            "team_servers": list(self.team_servers), "own_servers": list(self.own_servers),
            "unchecked": list(self.unchecked), "unchecked_targets": [],
            "team_server_ids": list(self.team_server_ids), "own_targets": [list(t) for t in self.own_targets],
            "other_members": {"members": self.other_members, "servers": self.other_servers},
            "can_unbind": self.can_unbind,
        }


UNBIND_NOT_AVAILABLE = (
    "unbinding while deleting is not available for this vault: give the key's servers another vault key first"
)
OWN_SERVER_PERSONAL_VAULT_ONLY = (
    "this Servonaut service only lets your own servers use keys from your personal vault"
)
OWN_SERVER_VAULT_NOT_MANAGED = (
    "your own servers can use keys from your personal vault, or from a team vault you own or administer"
)
OWN_SERVER_KEY_REFUSED = (
    "the Servonaut service refused this key for your server: it may have been deleted; choose the key again"
)
OWN_SERVER_TEAM_KEY_REFUSED = (
    "the Servonaut service refused this key for your server: it may have been deleted, "
    "or you no longer own or administer its team vault"
)
KEY_IN_USE_ON_SERVICE = (
    "the Servonaut service says this key is still in use; review the key again before deleting"
)
KEY_ASSIGNMENTS_CHANGED = (
    "the key's saved assignments changed since you reviewed them; review the key again"
)
VAULT_UNREADABLE = "could not read the vault; try again"
KEY_USAGE_MISSING = "the Servonaut service returned no usage for this key; review it again"


# Why a recovery key was refused, in the user's terms.
AWAITING_ACCESS_MESSAGE = (
    "Waiting for access to your team's vault: an owner's or admin's Servonaut grants it "
    "while it is open, automatically or after their approval."
)
ESCROW_KEY_NOT_REGISTERED = "the supplied escrow key is not registered for this vault"
RECOVERY_KEY_NOT_A_KEY = (
    "that is not a recovery key: a recovery key starts with SVRK1- and has 11 groups of five characters"
)
RECOVERY_KEY_TYPO = (
    "this recovery key has a typo: compare it character by character with the copy you wrote down"
)
RECOVERY_KEY_NOT_THIS_IDENTITY = (
    "this recovery key does not unlock your current vault identity: it may belong to an earlier "
    "identity, or it was replaced by Rotate recovery key or Reset identity"
)

# Said instead of NO_LOCAL_IDENTITY while this computer has a key file that was not opened.
KEYS_UNREADABLE = (
    "the vault keys on this computer could not be opened: run `servonaut vault status`, "
    "which says what to do next"
)


def keys_of_another_account(key_file: str) -> str:
    """Said by every way that would replace the key file of another account; nothing names whose it is."""
    return (
        "the vault keys on this computer belong to another Servonaut account, so they were not replaced. "
        f"Sign in as that account, or move {key_file} somewhere safe to use this account here; "
        "to switch back, swap the two files"
    )


class VaultDeviceRejected(VaultUserError):
    """A waiting device's request was rejected, and the service took the rejection."""


# Shown wherever an operation needs this device's vault identity and there is none.
NO_LOCAL_IDENTITY = (
    "this device has no vault identity yet; run `servonaut vault setup` on your first device, "
    "`servonaut vault devices add` on another one, or `servonaut vault recover`"
)


# Items that hold a key of a Servonaut feature are never displayed.
APP_KEY_NOT_SHOWN = "this item holds a Servonaut key and cannot be shown"


# A bound server's address or port is not the one its vault key was bound to:
# the pinned host keys belong to the old address, so the key is not used.
SERVER_MOVED_SINCE_BINDING = (
    "this server's address changed after its vault key was bound; "
    "bind the key again (Use Vault Key) to pin the new address"
)


# A request signed by a device the server no longer accepts fails with
# ``device_not_active``; ``details.status`` says why.
_INACTIVE_DEVICE_REASONS = {
    "rejected": "the other device rejected this registration; run `servonaut vault devices add` to try again",
    "revoked": "this device was revoked; recover it or add it again",
    "expired": "the approval window expired; run `servonaut vault devices add` to try again",
}

# Where people reach Servonaut support.
CONTACT_URL = "https://servonaut.dev/contact"
NOT_VERIFIED = (
    f"the data could not be verified on this computer; if this stays so, contact support at {CONTACT_URL}"
)

def recovery_needs_second_factor(details: object) -> str:
    """For the service's refusal to hand out recovery data without a recent second factor."""
    given = details if isinstance(details, Mapping) else {}
    then = "then run `servonaut vault recover` again with the same recovery key"
    if given.get("reason") == "mfa_not_enrolled":
        url = strip_terminal_controls(str(given.get("enroll_url") or ""))
        where = f"at {url}" if url.startswith("https://") else "on your account's security page"
        return (
            f"recovering this computer needs two-factor authentication: set it up {where}, sign in with "
            f"`servonaut login --force`, {then}"
        )
    return (
        "recovering this computer needs a second factor confirmed recently: run `servonaut login --force` "
        f"and confirm it there, {then}"
    )


# Refusals the user can act on; keyed by the server's machine-readable code.
#: For a reader whose own identity was reported: nothing else helps before a new one.
OWN_IDENTITY_REPORTED = (
    "your vault identity was reported compromised and has to be reset first; "
    "`servonaut vault status` says what to do before that"
)
OWN_IDENTITY_REPLACED = (
    "the service lists your vault identity as replaced by a newer one, so nothing is sealed to it; "
    "`servonaut vault status` says which identity is current"
)

_ACTIONABLE_CODES = {
    "vault_format_downgrade": (
        "nothing was saved: this vault uses the new format and the request did not. Update Servonaut and try again"
    ),
    "revision_conflict": "this item changed since it was read; reload and try again",
    "concurrent_change": "another change got in the way, so nothing was changed; try again",
    "identity_unconfirmed": (
        "your vault identity is not confirmed yet; open the confirmation e-mail, "
        "or sign in with MFA (`servonaut login --force`) and run `servonaut vault identity confirm`"
    ),
    "identity_compromised": (
        "this vault identity is marked compromised; `servonaut vault status` says what to do before you reset it"
    ),
    "mfa_required": "this needs a recent MFA sign-in; run `servonaut login --force` and try again",
    "step_up_required": "this needs a recent MFA sign-in; run `servonaut login --force` and try again",
    "mfa_enrollment_required": "turn on two-factor authentication for your account first",
    "vault_exists": "that vault already exists: there is one personal vault per account and one vault per team",
    "ssh_ca_unavailable": (
        "the Servonaut service cannot issue SSH certificates right now; "
        "nothing is wrong with your setup, so try again later"
    ),
    # Switching certificates on (or back on) is paused for teams the service
    # has not cleared yet; the pause covers the whole service.
    "ssh_ca_enable_frozen": (
        "switching on SSH certificates is paused on the Servonaut service for now; "
        f"nothing is wrong with your setup, so contact support at {CONTACT_URL} to ask for them for your team"
    ),
    # Another switch-on is in progress somewhere on the service, not necessarily
    # for this team.
    "ssh_ca_busy": (
        "the Servonaut service is busy switching on SSH certificates; "
        "nothing is wrong with your setup, so try again in a minute"
    ),
    "no_identity": (
        "this device does not hold your current vault identity; add it from an active device "
        "(`servonaut vault devices add`) or recover it (`servonaut vault recover`)"
    ),
    # The service takes no item writes while the vault key is due for rotation
    # (``details.current_version`` is the version to rotate from).
    "vault_rotation_required": (
        "the vault key must be rotated first, usually because a member left; a team owner or admin "
        "rotates it with Rotate vault key or `servonaut vault rotate --vault <vault>`, then try again"
    ),
    # Keys that Servonaut features keep in the personal vault (Memory Sync, config sync).
    "item_type_exists": (
        "your vault already holds a current and a next key of this kind; "
        "finish the key change that is in progress, then try again"
    ),
    "memory_key_in_use": "this vault item holds your Memory Sync key and is still in use; it was not deleted",
    "config_key_in_use": (
        "this vault item holds your config sync key and your snapshots still use it; it was not deleted"
    ),
    "device_signature_required": (
        "this needs your vault on this device; unlock or add this device to your vault, then try again"
    ),
}

_NOTHING_REMOVED = "nothing was removed: "
_EARLIER_REQUEST_OPEN = (
    "An earlier request to remove the vault got no answer and may still be carried out: look again in a few "
    "minutes before you decide anything"
)
_RECOVERY_KEY_STAYS = (
    "a vault recovery key can still open this vault. Servonaut cannot yet open a personal vault with it "
    "after an identity reset. Keep the vault if you want to wait until it can. To delete it for good, "
    "review it again and confirm that you give up the recovery key"
)
# For a recovery that cannot work yet: nothing about removing anything.
NEWER_KEY_OLDER_VAULT = (
    "this is a recovery key of the newer format, and the vault is shown as one of the older format. A vault never "
    "goes back to the older format, so nothing was done with it"
)
PERSONAL_RECOVERY_KEY_NOT_YET = (
    "Servonaut cannot yet open a personal vault with its recovery key after an identity reset. "
    "Keep the vault if you want to wait until it can."
)
RECOVERY_KEYS_NOT_CHECKABLE = (
    "after your identity reset, this version of Servonaut cannot check or use the recovery keys of this vault. "
    "A later version may be able to. If you want to wait for it, keep the vault."
)
NEWER_VAULT_ONLY = (
    "this account has used the new vault format on this computer, so a new personal vault is only made in it, and "
    "it cannot be made that way just now. Try again later"
)
PERSONAL_HAS_NO_RECOVERY_KEY = "This vault has no recovery key in use, so there is nothing to recover it with."
_START_OVER_REFUSALS = {code: _NOTHING_REMOVED + text for code, text in {
    "vault_still_openable": (
        "the Servonaut service says your vault identity can still open this vault; refresh and open it, "
        f"and if it still does not open, contact support at {CONTACT_URL}"
    ),
    "recovery_key_exists": _RECOVERY_KEY_STAYS,
    "version_conflict": "the vault changed while you were reading; review it again",
    "invalid_signature": (
        "the Servonaut service did not accept the signature; review the vault again, and if this stays so, "
        f"contact support at {CONTACT_URL}"
    ),
    "no_identity": _ACTIONABLE_CODES["no_identity"],
    "identity_unconfirmed": _ACTIONABLE_CODES["identity_unconfirmed"],
    "concurrent_change": "the vault was changed at the same moment; try again",
    "identity_compromised": OWN_IDENTITY_REPORTED,
    "identity_not_ready": _ACTIONABLE_CODES["no_identity"],
    "reset_pending": "a reset of your vault identity is waiting; finish or cancel the reset first",
    "mfa_required": "this needs a recent second factor; run `servonaut login --force`, then repeat",
    "vault_read_only": "the Servonaut service is not accepting vault changes right now; try again later",
    "feature_disabled": "this is switched off on the Servonaut service right now; try again later",
    "rate_limited": "too many requests; {reason}",
    "not_personal": "only your own personal vault can be removed",
    "no_local_identity": (
        "this computer has no vault identity yet. If no other computer has it either and your recovery key is "
        "lost, run `servonaut vault reset-identity --reason lost_all_devices`; otherwise add this computer "
        "(`servonaut vault devices add`) or run `servonaut vault recover`"
    ),
    "needs_update": "your personal vault uses the new vault format; update Servonaut on this computer to open it",
    "state_unknown": (
        "the Servonaut service does not say whether anything else can still open this vault; "
        "try again later, or update Servonaut"
    ),
    "capability_missing": "this Servonaut service cannot remove a vault yet; try again later",
    "vault_unverified": (
        f"the vault's data does not fit together; if this stays so, contact support at {CONTACT_URL}"
    ),
    "name_mismatch": "what you typed does not match",
    "vault_key_held": (
        "your vault identity holds this vault's key, but this version of Servonaut cannot use it. Update Servonaut"
    ),
    "unreadable_answer": "the service's answer about this vault could not be read; try again, or update Servonaut",
    "could_not_check": "the vault could not be checked ({reason}); try again",
    "recovered_key_exists": (
        "your vault identity holds a key to this vault that was recovered with a recovery key. This version "
        "of Servonaut cannot open it yet. Keep the vault if you want to wait for one that can. To delete it "
        "for good, review it again and confirm that you give it up"
    ),
    "recovery_and_recovered_key_exist": (
        "a vault recovery key can still open this vault, and your vault identity holds a key to it that was "
        "recovered with a recovery key. This version of Servonaut cannot open it yet. Keep the vault if you "
        "want to wait for one that can. To delete it for good, review it again and confirm that you give up "
        "both"
    ),
    "refused": "the Servonaut service refused ({reason})",
}.items()}
# A whole sentence of its own, for when more than an update is needed: trying again does not help here.
_NEEDS_LIBRARY = "nothing was removed. {reason}"
_START_OVER_REFUSALS["vault_gone"] = "this vault no longer exists; nothing was changed on this computer"
_START_OVER_REFUSALS["outcome_pending"] = (
    "the Servonaut service did not answer. Your vault is still there right now, but the request may still "
    "be carried out. Look again in a few minutes before you decide anything"
)
_START_OVER_REFUSALS["outcome_unknown"] = (
    "we could not tell whether your vault was removed: the Servonaut service did not answer. "
    "Nothing else was changed on this computer. Start over again; it checks first"
)

# An SSH key rotation first rotates a vault key that is due; these say why it
# stopped there, before any server was touched.
VAULT_ROTATION_NOT_PERMITTED = (
    "the vault key must be rotated before this SSH key can be replaced, usually because a member left, "
    "and only a team owner or admin can do that; ask one to run `servonaut vault rotate --vault {vault_id}` "
    "or use Rotate vault key, then try again; no server was changed"
)
VAULT_ROTATION_FAILED = (
    "the vault key must be rotated before this SSH key can be replaced, and rotating it failed "
    "({reason}); no server was changed"
)

# A service can run with SSH certificates switched off; that is the service's
# choice rather than a failure, so it reads as information, not an error.
SSH_CA_SWITCHED_OFF = (
    "SSH certificates are switched off on this Servonaut service. "
    "Team members connect with vault keys."
)

# ``feature_disabled`` names the feature switched off on the service in ``details.feature``.
# Reasons are shown inside "... failed (reason)." so they carry no final stop.
_DISABLED_FEATURES = {
    "ssh_ca": SSH_CA_SWITCHED_OFF.rstrip("."),
}

# A 426 about the vault format, by ``details.reason``: the sentence where an update
# helps, and the one for an installation that lacks the post-quantum algorithms.
_NO_POST_QUANTUM = (
    "this installation of Servonaut can't use the encryption the new vault format needs, because its "
    "encryption library is too old or was built without it"
)
_FORMAT_REASONS = {
    "vault_format_2": (
        "this vault uses the new vault format, which this version of Servonaut cannot open; update Servonaut",
        f"this vault uses the new vault format, and {_NO_POST_QUANTUM}",
    ),
    "header_required": (
        "this needs the new vault format, which this version of Servonaut cannot do; update Servonaut",
        f"this needs the new vault format, and {_NO_POST_QUANTUM}",
    ),
    "approver_outdated": (
        "the computer that approves cannot use the new vault format; update Servonaut there, "
        "or add the new computer with your recovery key",
        f"this computer cannot approve: {_NO_POST_QUANTUM}; approve on another computer, "
        "or add the new computer with your recovery key",
    ),
    "new_device_outdated": (
        "the new computer cannot use the new vault format; update Servonaut on it",
        f"the new computer cannot use the new vault format, and {_NO_POST_QUANTUM}",
    ),
}


def vault_format_message(reason: str, *, missing_library: bool, minimum_version: str = "") -> str:
    """The sentence for a 426 about the vault format; an unknown reason reads as ``vault_format_2``."""
    update, missing = _FORMAT_REASONS.get(reason, _FORMAT_REASONS["vault_format_2"])
    if missing_library:
        return missing
    # A minimum this app already meets would only say that the update changes nothing.
    if minimum_version and compare_versions(minimum_version, get_client_identity().version) != 1:
        minimum_version = ""
    return f"{update} (version {minimum_version} or newer)" if minimum_version else update


# ``entitlement_required`` names the missing plan feature in ``details.feature``.
_PLAN_FEATURES = {
    "personal_vault": "a personal vault",
    "team_vault": "a team vault",
    "ssh_ca": "SSH certificates",
}


# One damaged answer must not cost a good item: deleting is never the first step.
_TRY_AGAIN_FIRST = (
    "Try again; only if it stays, delete it and store the value again, or ask the vault's owner"
)
# Why an item is not used.  Each says what to do; none holds anything of the item.
_ITEM_REFUSALS = {
    "older_format": (
        "it is in the older format although this vault was changed to the new one. Do not use it. "
        + _TRY_AGAIN_FIRST
    ),
    "newer_item": (
        "it is in the new format but the service shows its vault in the older one. Do not change this vault; "
        "update Servonaut and tell the vault's owner"
    ),
    "older_revision": (
        "the service shows an older copy than this computer has already read. Do not use it; try again, and "
        "if it stays, tell the vault's owner"
    ),
    "other_content": (
        "its content or author differs from what this computer read under the same revision. Do not use it; "
        "tell the vault's owner"
    ),
    "key_version": (
        "it is still under an earlier vault key. Ask an owner or admin of the vault to store it again"
    ),
    "no_key": "the service sent no key for it. " + _TRY_AGAIN_FIRST,
    "unreadable": "it cannot be opened with the key of this vault. " + _TRY_AGAIN_FIRST,
    "untrusted": (
        "nobody who may save items in this vault signed it. Ask an owner or admin of the vault to check it "
        "and store it again"
    ),
}
_NO_ACCESS_TO_WRITE = (
    "nothing was saved: you have no access under the current vault key. Ask an owner or admin of this vault to "
    "run `servonaut vault grants process`"
)


def item_refusal(item_id: str, code: str) -> str:
    """The sentence for an item that is not used, or for a write without access."""
    if code == "no_access":
        return _NO_ACCESS_TO_WRITE
    return f"vault item {terminal_safe(item_id)} was not used: {_ITEM_REFUSALS[code]}."


def is_feature_disabled(exc: BaseException, feature: str) -> bool:
    """Whether *exc*, or the API refusal a wrapper was raised from, says *feature* is switched off."""
    cause = exc.__cause__
    if not isinstance(exc, (VaultUserError, APIError)) and isinstance(cause, APIError):
        exc = cause
    if not isinstance(exc, APIError) or exc.code != "feature_disabled":
        return False
    details = exc.details if isinstance(exc.details, dict) else {}
    return details.get("feature") == feature


_SUPPORT = f"if this stays so, contact support at {CONTACT_URL}"

# A fixed sentence for every other failure class of this package, by class name (the classes live in
# modules that import this one). A subclass without its own entry takes its parent's.
_CLASS_REASONS = {
    "VaultStateError": f"the vault's data is not what this computer expected; try again, and {_SUPPORT}",
    "VaultChainAheadError": "the vault changed while it was being read; try again",
    "VaultItemNotTrustedError": (
        f"an item in this vault could not be verified, so it was not used; {_SUPPORT}"
    ),
    "BindingDestinationChangedError": SERVER_MOVED_SINCE_BINDING,
    "IdentityPinChangedError": (
        "a member's vault identity changed since it was approved on this computer; "
        "compare their new safety number with them and approve it before you go on"
    ),
    "IdentityProtocolError": (
        "a step for your vault identity could not be verified; run `servonaut vault status`, "
        "which shows where this computer stands, then try again"
    ),
    "RecoveryKeyMismatchError": RECOVERY_KEY_NOT_THIS_IDENTITY,
    "LocalStateError": (
        "this computer's vault records could not be used, or the service showed something older than "
        f"they hold; try again, and {_SUPPORT}"
    ),
    "VaultHeadMovedError": "the vault changed while it was being read; try again",
    "CertificateValidationError": (
        f"the SSH certificate data did not pass this computer's checks, so it was not used; {_SUPPORT}"
    ),
    "IssuanceAuditError": (
        f"the certificate issuance log could not be verified on this computer; run the audit again, and {_SUPPORT}"
    ),
    "KnownHostsError": (
        "the team's known_hosts file could not be written; check the server names and ports, and that "
        "only you can write to the .servonaut folder in your home directory"
    ),
    "ReadOnlyVaultProviderError": (
        "a vault's secrets cannot be changed this way; use the Vault screen or `servonaut vault`"
    ),
    "VaultCryptoError": f"vault data or a key could not be read; try again, and {_SUPPORT}",
    "UnreadableAnswer": "the service's answer about the vault could not be read; try again, or update Servonaut",
}


def _class_reason(exc: BaseException) -> str | None:
    for cls in type(exc).__mro__:
        if cls.__module__.startswith(f"{__package__}.") and cls.__name__ in _CLASS_REASONS:
            return _CLASS_REASONS[cls.__name__]
    return None


class DeviceReportError(VaultUserError):
    """A device could not be reported; the text says whether it is still trusted.

    ``outcome`` is ``refused`` (nothing was stored), ``unknown`` (no usable answer
    came back) or ``removed`` (this computer is no device any more and cannot report itself).
    """

    def __init__(self, device_id: str, report_reason: str, cause: BaseException, *, outcome: str) -> None:
        self.device_id = strip_terminal_controls(device_id)
        self.outcome = outcome
        again = f"`servonaut vault devices revoke {self.device_id} --reason {report_reason}`"
        why = vault_failure_reason(cause)
        if outcome == "refused":
            text = f"The report was refused ({why}). This device is still trusted. Repeat it with {again}."
        elif outcome == "removed":
            text = (
                "This computer is already removed from your devices, so it can't send this report itself. "
                f"Run {again} on another of your devices."
            )
        else:
            text = (
                f"It isn't known whether the report arrived ({why}). Look at `servonaut vault devices list`, "
                f"then run {again} again."
            )
        super().__init__(text)


def refusal_code(exc: BaseException) -> str | None:
    """The code of the first refusal of vault data behind *exc*, through intentional wrappers."""
    from .chain import VaultRefused  # imported here: chain imports this module

    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, VaultRefused):
            return current.code
        seen.add(id(current))
        current = current.__cause__
    return None


#: After a change of the vault key nobody knows the outcome of.
IF_KEY_NOT_CHANGED = "If the vault key was not changed, run `servonaut vault rotate --vault {vault}`."
KEY_CHANGED = "The vault key was changed."


def done_before(exc: BaseException) -> tuple[str, ...]:
    """What the same run did to the vault before it stopped: it stands, and has to be said too."""
    return tuple(getattr(exc, "done_before", ()))


def add_done_before(exc: BaseException, said: Iterable[str]) -> None:
    """Note on *exc*, whatever kind it is, what was done earlier than all it says already."""
    exc.done_before = (*said, *done_before(exc))  # type: ignore[attr-defined]


def note_key_change(exc: BaseException, how_far: KeyChange) -> None:
    """Note on *exc* how far the change of the vault key was when it stopped the run."""
    exc.key_change = how_far  # type: ignore[attr-defined]


def key_change_of(exc: BaseException) -> KeyChange:
    """How far the change of the vault key was when *exc*, or what is behind it, stopped the run."""
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if (how_far := getattr(current, "key_change", None)) is not None:
            return how_far
        seen.add(id(current))
        current = current.__cause__
    return KeyChange.NOT_SENT


def say_key_changed(exc: BaseException, said: Iterable[str]) -> None:
    """Note on *exc* that the vault key was changed, in the words of *said*."""
    note_key_change(exc, KeyChange.MADE)
    exc.done_before = (  # type: ignore[attr-defined]
        *said, *(note for note in done_before(exc) if note != KEY_CHANGED))


def vault_failure_reason(exc: BaseException) -> str:
    """Return the short reason shown after "... failed" for *exc*, without control characters."""
    return strip_terminal_controls(_failure_reason(exc))


def is_transport_failure(exc: BaseException) -> bool:
    """Whether a request to the Servonaut service got no answer (or could not be sent)."""
    # Named rather than imported: httpx is an optional install.
    return any(
        cls.__name__ == "TransportError" and cls.__module__.partition(".")[0] == "httpx"
        for cls in type(exc).__mro__
    )


def is_unverified_data(exc: BaseException) -> bool:
    """Whether signed vault data did not verify, which another try does not change.

    The subclasses mean something else: a vault that changed meanwhile, or a
    changed identity that waits for approval.
    """
    return type(exc) in (IntegrityError, UnknownSignerError)


def loggable_failure(exc: BaseException) -> str:
    """The exception class and, for an API refusal, its status and code: never a message that may hold names."""
    if isinstance(exc, APIError):
        # A used-up limit or a service fault is long on screen: the log needs its status and code only.
        reason = _status_text(exc) if _is_service_fault(exc) else vault_failure_reason(exc)
        return f"{type(exc).__name__}: {reason}"
    return type(exc).__name__


def _is_service_fault(exc: APIError) -> bool:
    """Whether *exc* is a 429 or 5xx that no more specific sentence explains."""
    return (
        (exc.status == 429 or (exc.status or 0) >= 500)
        and exc.code not in _ACTIONABLE_CODES
        and exc.code not in ("feature_disabled", "device_not_active")
    )


def _status_text(exc: APIError) -> str:
    """The HTTP status, the service's code and the refused field: nothing else the service sent."""
    code = exc.code if isinstance(exc.code, str) and _SAFE_CODE.fullmatch(exc.code) else None
    status = f"HTTP {exc.status}" if exc.status else "request error"
    reason = f"{status}, {code}" if code else status
    field = exc.details.get("field") if isinstance(exc.details, dict) else None
    if isinstance(field, str) and _SAFE_FIELD.fullmatch(field):
        reason += f", field {field}"
    return reason


def _failure_reason(exc: BaseException) -> str:
    """The short reason shown after "... failed" for *exc*.

    A generic wrapper (for example the SSH resolver's) is looked through when
    it was raised from a user-safe error or an API refusal.
    """
    cause = exc.__cause__
    if not isinstance(exc, (VaultUserError, APIError)) and isinstance(cause, (VaultUserError, APIError)):
        return _failure_reason(cause)
    if isinstance(exc, VaultUserError):
        return str(exc)
    if getattr(exc, "user_message_safe", False) is True:
        # A wrapper whose own message is written for users (no cause to look through).
        return str(exc)
    if isinstance(exc, VaultFormatRequiredError):
        return exc.message
    if isinstance(exc, ClientUpdateRequiredError):
        return format_update_required_message(exc)
    if isinstance(exc, APIError) and exc.code == "device_not_active":
        details = exc.details if isinstance(exc.details, dict) else {}
        reason = _INACTIVE_DEVICE_REASONS.get(str(details.get("status")))
        if reason:
            return reason
    if isinstance(exc, APIError) and exc.code in _ACTIONABLE_CODES:
        return _ACTIONABLE_CODES[exc.code]
    if isinstance(exc, APIError) and exc.code == "feature_disabled":
        details = exc.details if isinstance(exc.details, dict) else {}
        return _DISABLED_FEATURES.get(
            str(details.get("feature")), "this feature is switched off on this Servonaut service right now",
        )
    if isinstance(exc, APIError) and exc.code == "entitlement_required":
        details = exc.details if isinstance(exc.details, dict) else {}
        feature = _PLAN_FEATURES.get(str(details.get("feature")))
        return f"your plan does not include {feature}" if feature else "your plan does not include this feature"
    if isinstance(exc, APIError):
        if not _is_service_fault(exc):
            return _status_text(exc)
        if exc.status == 429:
            said = f"too many requests; {wait_text(retry_after_seconds(exc))}"
        else:
            said = "the Servonaut service had a problem and nothing is wrong with your setup; try again later"
        # No brackets: callers put the whole reason in brackets themselves.
        return f"{said}; {_status_text(exc)}"
    if is_transport_failure(exc):
        return NO_ANSWER
    if is_unverified_data(exc):
        return NOT_VERIFIED
    if isinstance(exc, ValidationError):
        # Written on this computer; it quotes what was typed.
        return str(exc).rstrip(".")
    return _class_reason(exc) or type(exc).__name__


# --- Adding this computer ----------------------------------------------------

COMPUTER_NOT_ADDED = (
    "this computer was not added: the service no longer has it. Choose Add device to try again, "
    "or use the recovery key"
)


def without_retry_advice(reason: str) -> str:
    """*reason* for a sentence that says itself how to add this computer again."""
    if reason == COMPUTER_NOT_ADDED:
        return reason.split(": ", 1)[1].split(". ", 1)[0]
    if reason in _INACTIVE_DEVICE_REASONS.values():
        return reason.split("; ", 1)[0]
    return reason


_KEYS_SAVED = "this computer's keys are saved, but the service has not confirmed the computer yet; "
NOT_CONFIRMED_YET = _KEYS_SAVED + "Servonaut asks again at its next start, so start it again soon"
NOT_CONFIRMED_SIGN_IN = _KEYS_SAVED + "sign in again, then restart Servonaut"
NOT_CONFIRMED_UPDATE = _KEYS_SAVED + "update the app, then restart it"
