"""The next vault step for this user, worked out from what the service reports.

Pure functions: they read the identity status (``GET /api/v1/vault/identity/me``
as returned by ``VaultCommandService.status``) and the vault list, and never
make requests. Every message is fixed client text, so it is safe to show as-is.
"""
from __future__ import annotations

import shlex
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from typing import Any, Optional

from ..format2_switch import Format2Switch, release_switch
from .app_update import NEEDS_UPDATE, needs_app_update, update_needed_message, vault_called
from .ca_certificates import when_label
from .display import shown_text, terminal_safe
from .errors import AWAITING_ACCESS_MESSAGE
from .pending_reset import pending_reset
from .reset_impact import ResetImpact, VaultAtStake, identity_holders
from .start_over import (
    ESCROW,
    HELD_BY_MEMBER,
    LOCKED_OUT,
    OWNER_ESCROW,
    VIA_OWNER,
    can_discard,
    holder_names,
    holders_need_support,
    is_closed,
    offer,
    shows_newer_format,
    personal_state,
    team_state,
)


@dataclass(frozen=True)
class NextStep:
    """One thing the user should do next, for the CLI and the Vault screen."""

    code: str
    message: str
    command: Optional[str] = None
    # Vault screen button that performs the step, when there is one.
    action: Optional[str] = None

    def to_dict(self) -> dict[str, Optional[str]]:
        return asdict(self)


SETUP = NextStep(
    "setup",
    "Create your vault identity and write down its recovery key.",
    "servonaut vault setup",
    "vault_setup",
)
ADD_DEVICE = NextStep(
    "add_device",
    "Your vault identity lives on another device. Add this device and approve it there, "
    "or recover it here with your recovery key.",
    "servonaut vault devices add",
    "vault_add_device",
)
#: No device has used the identity yet, so there is none to approve this computer.
RECOVER_ONLY = NextStep(
    "recover_device",
    "Your vault identity is not on this computer. Recover it here with your recovery key.",
    "servonaut vault recover",
    "vault_recover",
)
def reset_asked_here(reset: Mapping[str, Any]) -> NextStep:
    """The step while the reset noted on this computer waits and no process is known to hold its keys."""
    return NextStep(
        "confirm_reset",
        f"A reset of your vault identity was requested from this computer on "
        f"{when_label(reset.get('requested_at'))}. Confirm it with the link in the e-mail, then run "
        "`servonaut vault recover` and enter the recovery key shown for that request.",
    )


def reset_elsewhere(reset: Mapping[str, Any]) -> NextStep:
    """The step on a computer without the identity while a reset asked for elsewhere waits."""
    return NextStep(
        "confirm_reset",
        f"A reset of your vault identity was requested on {when_label(reset.get('requested_at'))}. Confirm it "
        "with the link in the e-mail, or cancel it there if you did not ask for it. Once it is finished, run "
        "`servonaut vault recover` and enter your new recovery key.",
    )


RECOVER_DEVICE = NextStep(
    "recover_device",
    "This computer used your vault before, but its vault key file is missing. "
    "Recover it with your recovery key: your vaults and items are safe on the server.",
    "servonaut vault recover",
    "vault_recover",
)
KEYS_LOCKED = NextStep(
    "keys_locked",
    "Unlock your system keyring (your desktop's password store), then try again. If it is unlocked "
    "already and this stays, run `servonaut vault devices add` or `servonaut vault recover`.",
    "servonaut vault status",
)
#: The key file cannot be read, or the signed-in account is not known: no way out is named.
KEYS_UNKNOWN = NextStep(
    "keys_locked",
    "Unlock your system keyring (your desktop's password store), then try again.",
    "servonaut vault status",
)
#: The keys here are not this account's, so only signing in as their account is named.
KEYS_OTHER_ACCOUNT = NextStep(
    "keys_other_account",
    "The vault keys on this computer belong to another Servonaut account. "
    "Sign in as that account to use them.",
)


def keys_other_account(key_file: str) -> NextStep:
    """:data:`KEYS_OTHER_ACCOUNT`, naming the file to move for using this account here."""
    return replace(KEYS_OTHER_ACCOUNT, message=(
        "The vault keys on this computer belong to another Servonaut account. "
        f"Sign in as that account, or move {key_file} somewhere safe to use this account here. "
        "To switch back, swap the two files."
    ))


REMOVED_DEVICE = NextStep(
    "device_removed",
    "This computer is no longer one of your vault devices. Recover it with your recovery key, "
    "or add it again and approve it on a device where your vault is unlocked.",
    "servonaut vault recover",
    "vault_recover",
)
RESET_IDENTITY = NextStep(
    "reset_identity",
    "Your vault identity was reported compromised. Reset it to get a new one.",
    "servonaut vault reset-identity --reason compromised",
    "vault_reset",
)
CONFIRM_IDENTITY = NextStep(
    "confirm_identity",
    "Confirm your vault identity: open the link we e-mailed you, "
    "or sign in again with two-factor and confirm it here.",
    "servonaut vault identity confirm",
    "vault_confirm_identity",
)
AWAITING_ACCESS = NextStep(
    "awaiting_access",
    AWAITING_ACCESS_MESSAGE,
)
CREATE_VAULT = NextStep(
    "create_vault",
    "Create your personal vault to keep SSH keys and secrets encrypted.",
    "servonaut vault create --name Personal",
    "vault_create",
)
#: A vault made now would belong to the identity that the waiting reset replaces.
RESET_WAITS = NextStep(
    "reset_waits",
    "Create your vault after the waiting reset of your vault identity is finished or cancelled.",
)
NO_VAULT = NextStep(
    "no_vault",
    "You have no vault yet. A team owner or admin creates the team vault; "
    "a personal vault needs a plan that includes it.",
)
READY = NextStep("ready", "Your vault is ready.")

_START_OVER_COMMAND = "servonaut vault start-over"

# Personal vaults without a key. A command is named only where it can act: the
# service can remove a vault and nothing else is in the way. No screen does it yet.
_PERSONAL_STEPS = {
    "start_over": NextStep(
        "start_over",
        "Your personal vault cannot be opened any more: as far as the Servonaut service knows, no device "
        "and no recovery key holds its key. "
        "You can start over with an empty vault; the items in the old one are lost.",
        _START_OVER_COMMAND,
    ),
    "keep_vault_recovery_key": NextStep(
        "keep_vault_recovery_key",
        "Your personal vault can only be opened with its own recovery key (it starts with SVTR1-). "
        "The key still works, but Servonaut cannot yet open a personal vault with it after an identity "
        "reset. Keep the key and the vault if you want to wait until it can.",
    ),
    "vault_state_unknown": NextStep(
        "vault_state_unknown",
        "Your personal vault cannot be opened on this computer, and the Servonaut service does not say "
        "whether anything else can still open it. Nothing was changed. "
        "Try again later, or update Servonaut.",
    ),
    "vault_cannot_be_removed": NextStep(
        "vault_cannot_be_removed",
        "Your personal vault cannot be opened any more, and this Servonaut service cannot remove a "
        "vault yet. Try again later.",
    ),
    "vault_reset_pending": NextStep(
        "vault_reset_pending",
        "Your personal vault cannot be opened on this computer, and a reset of your vault identity is "
        "waiting. Finish or cancel the reset first.",
    ),
}
# The part of an identity status that says the identity can be used.
_USABLE_IDENTITY = {"remote": {"identity": {"trust_status": "confirmed"}}, "local_identity": True}
_REFUSAL_CODES = {"reset_pending": "vault_reset_pending", "capability_missing": "vault_cannot_be_removed"}
# ``another_admin`` is not listed: the waiting message already says it.
_TEAM_CODES = {
    ESCROW: "team_escrow", OWNER_ESCROW: "team_owner_escrow",
    HELD_BY_MEMBER: "held_by_member", LOCKED_OUT: "team_locked_out",
    VIA_OWNER: "team_via_owner",
}
HOLDER_NEEDS_SUPPORT = "holder_needs_support"
# Which vault to explain first when several cannot be opened.
# An update comes first: it is the one thing the person can do at once.
_PROBLEM_ORDER = (NEEDS_UPDATE, *_PERSONAL_STEPS, HOLDER_NEEDS_SUPPORT, *_TEAM_CODES.values())
# With the newer format a vault that its printed key opens comes before what only waits.
_PAPER = _TEAM_CODES[ESCROW]
_ACTIONS_FIRST = (NEEDS_UPDATE, _PAPER, *(code for code in _PROBLEM_ORDER if code not in (NEEDS_UPDATE, _PAPER)))
# How many key holders are named before the rest are only counted.
_NAMED_HOLDERS = 2


def identity_replaced(status: object, own_fingerprint: Optional[str]) -> bool:
    """Whether the account has another vault identity now than the one this computer holds."""
    remote = status.get("remote") if isinstance(status, Mapping) else None
    identity = remote.get("identity") if isinstance(remote, Mapping) else None
    named = identity.get("fingerprint") if isinstance(identity, Mapping) else None
    return bool(own_fingerprint) and bool(named) and named != own_fingerprint


def nobody_can_approve(status: object) -> bool:
    """Whether no device could approve this computer: none has used the identity yet.

    So it is after a reset whose computer stopped waiting for the e-mail.
    """
    remote = status.get("remote") if isinstance(status, Mapping) else None
    holding = identity_holders(remote.get("devices") if isinstance(remote, Mapping) else None)
    return holding is not None and not any(device.get("last_seen_at") for device in holding)


def identity_step(status: Mapping[str, Any]) -> Optional[NextStep]:
    """The identity step still to do, or ``None`` once the identity is usable."""
    remote = status.get("remote") if isinstance(status, Mapping) else None
    identity = remote.get("identity") if isinstance(remote, Mapping) else None
    local = status.get("local_identity") if isinstance(status, Mapping) else None
    if not isinstance(identity, Mapping):
        return SETUP
    if not local:
        if status.get("custody_missing") is True:
            return RECOVER_DEVICE
        waiting = pending_reset(remote)
        if waiting is not None:
            return reset_elsewhere(waiting)
        return RECOVER_ONLY if nobody_can_approve(status) else ADD_DEVICE
    trust = identity.get("trust_status")
    if trust == "compromised":
        return RESET_IDENTITY
    if trust == "pending_confirmation":
        return CONFIRM_IDENTITY
    return None


_LET_IN_COMMAND = "servonaut vault grants process"
_REPORTED = "Your vault identity was reported compromised."


def _at_stake_clause(vault: VaultAtStake) -> str:
    waiting = ", ".join(f'"{name}"' for name in vault.waiting) or "nobody yet"
    if vault.others_reported:
        who = ", ".join(f'"{name}"' for name in vault.reported_holders) or "one other member"
        what = f'besides you only {who} can open "{vault.name}", whose vault identity was reported as well'
    else:
        what = f'you are the only member who can open "{vault.name}"'
    return f"{what} (waiting for access: {waiting})"


def before_reset(step: NextStep, impact: ResetImpact) -> NextStep:
    """The reset step, saying first what to secure while a team depends on this identity."""
    if impact.team_vaults:
        vaults = "; ".join(_at_stake_clause(vault) for vault in impact.team_vaults)
        message = (
            f"{_REPORTED} Do not reset it yet: {vaults}. "
            "Let someone else into each of these first, then reset it."
        )
    elif not impact.fully_known:
        names = "".join(f' "{name}"' for name in impact.unchecked)
        message = (
            f"{_REPORTED} Before you reset it, make sure someone else can open your team vaults{names}: "
            "this could not be checked."
        )
    else:
        return step
    return replace(step, message=message, command=_LET_IN_COMMAND, action="vault_grants")


def vault_step(
    vaults: Sequence[Mapping[str, Any]],
    *,
    status: Mapping[str, Any],
    can_create_personal: bool,
    switch: Optional[Format2Switch] = None,
) -> NextStep:
    """The vault step for a user whose identity is confirmed."""
    if not vaults:
        if not can_create_personal:
            return NO_VAULT
        return CREATE_VAULT if pending_reset(status.get("remote")) is None else RESET_WAITS
    blocked = blocking_vaults(vaults, status, switch)
    if blocked:
        step, *others = [problem_step(*pair) for pair in blocked]
        if others:  # a vault closed for its own reason is said too, with what can be done about it
            other = others[0]
            # A step that can be taken now keeps its own command; an update has none.
            kept = step if step.code == _PAPER else replace(other, code=step.code)
            step = replace(kept, message=f"{step.message} {other.message}")
        return step
    if any(is_awaiting_access(vault, switch) for vault in vaults):
        return AWAITING_ACCESS
    return READY


_VIEWER_HAS_NO_KEY = (
    "You are a viewer in this team, and viewers can't open its vaults. "
    "An owner or admin of the team can change your role."
)


def no_access_sentence(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> Optional[str]:
    """What ``vault status`` says of a vault this person holds no key for, with its command.

    None where it has nothing to say: the vault needs a newer app, or the
    person's role is unknown.
    """
    if vault.get("kind") == "personal":
        code = closed_personal_code(vault, switch)
    else:
        code = vault_problem(vault, _USABLE_IDENTITY, switch)
    if code == NEEDS_UPDATE:
        return None
    if code is not None:
        step = problem_step(code, vault)
    elif is_awaiting_access(vault, switch):
        step = AWAITING_ACCESS
    elif vault.get("kind") == "team" and vault.get("my_role") == "viewer":
        return _VIEWER_HAS_NO_KEY
    else:
        return None
    return f"{step.message} Run `{step.command}`." if step.command else step.message


def next_step(
    status: Mapping[str, Any],
    vaults: Optional[Sequence[Mapping[str, Any]]] = None,
    *,
    can_create_personal: bool = False,
    switch: Optional[Format2Switch] = None,
) -> NextStep:
    """The identity step first; then, when the vault list is known, the vault step."""
    step = identity_step(status)
    if step is not None:
        return step
    if vaults is None:
        return READY
    return vault_step(vaults, status=status, can_create_personal=can_create_personal, switch=switch)


def vault_problem(
    vault: Mapping[str, Any], status: Mapping[str, Any], switch: Optional[Format2Switch] = None,
) -> Optional[str]:
    """The step code explaining why *vault* cannot be opened; None when there is nothing to explain."""
    # Asked first: what such a vault shows of grants and roles says nothing about them.
    if needs_app_update(vault, switch):
        return NEEDS_UPDATE
    if not is_closed(vault, switch):
        return None
    if vault.get("kind") == "personal":
        return _personal_problem(vault, status, switch)
    if vault.get("kind") != "team":
        return None
    state = team_state(vault)
    if state == HELD_BY_MEMBER and holders_need_support(vault):
        return HOLDER_NEEDS_SUPPORT
    return _TEAM_CODES.get(state or "")


def _personal_problem(
    vault: Mapping[str, Any], status: Mapping[str, Any], switch: Optional[Format2Switch],
) -> Optional[str]:
    state = personal_state(vault)
    if state is None:
        return "vault_state_unknown"
    if state == ESCROW:
        return "keep_vault_recovery_key"
    result = offer(vault, status, switch)
    if result.kind == "start_over":
        return "start_over"
    # An identity that is not ready has its own step, which comes first.
    return _REFUSAL_CODES.get(result.reason or "")


def closed_personal_code(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> Optional[str]:
    """:func:`vault_problem` of a closed personal vault for someone whose identity is usable."""
    if needs_app_update(vault, switch):
        return NEEDS_UPDATE
    return _personal_problem(vault, _USABLE_IDENTITY, switch)


def blocking_vaults(
    vaults: Sequence[Mapping[str, Any]], status: Mapping[str, Any], switch: Optional[Format2Switch] = None,
) -> list[tuple[str, Mapping[str, Any]]]:
    """The step codes and vaults to explain first, when vaults cannot be opened.

    One vault, or two when an update and another reason are both to be said.
    """
    newer = (switch or release_switch()).ready
    order = _ACTIONS_FIRST if newer else _PROBLEM_ORDER
    found = sorted(
        ((code, vault) for vault in vaults if (code := vault_problem(vault, status, switch)) is not None),
        key=lambda pair: order.index(pair[0]),
    )
    others = [pair for pair in found[1:] if pair[0] != NEEDS_UPDATE]
    said_too = found and (found[0][0] == NEEDS_UPDATE or (newer and found[0][0] == _PAPER))
    return found[:1] + (others[:1] if said_too else [])


# Of a newer vault: what is true today, without promising when that changes.
_NEWER_KEY_KEPT = (
    "Your personal vault can only be opened with its own recovery key (it starts with SVTR2-). Servonaut "
    "cannot open this vault with that recovery key after an identity reset yet. A later version may be able "
    "to. If you want to wait for it, keep the vault."
)


def problem_step(code: str, vault: Mapping[str, Any]) -> NextStep:
    """The step for a :func:`vault_problem` code, with service names made inert."""
    if code == "keep_vault_recovery_key":
        step = _PERSONAL_STEPS[code]
        if shows_newer_format(vault):
            step = replace(step, message=_NEWER_KEY_KEPT)
        if not can_discard(vault):
            return step
        return replace(
            step, command=_START_OVER_COMMAND,
            message=f"{step.message} If you no longer have the key, you can start over with an empty vault.",
        )
    if code in _PERSONAL_STEPS:
        return _PERSONAL_STEPS[code]
    name = shown_text(vault.get("name") or "", "Unnamed vault")
    if code == NEEDS_UPDATE:
        return NextStep(code, update_needed_message(vault_called(vault, name)))
    if code == "held_by_member":
        return NextStep(code, _held_message(name, vault))
    if code == HOLDER_NEEDS_SUPPORT:
        return NextStep(code, _support_message(name, vault))
    if code == "team_owner_escrow":
        return NextStep(
            code,
            f'You cannot open the team vault "{name}" with your new vault identity. The team\'s owner can '
            "recover it with the vault's recovery key and then approve your new identity. Ask them to do "
            "that. Nothing is lost.",
        )
    if code == "team_via_owner":
        return NextStep(
            code,
            f'You cannot open the team vault "{name}" with your new vault identity. Only an admin whose vault '
            "identity was reported compromised can help: they give the team's owner access first, then the "
            "owner changes the vault key and approves you. That admin must not reset their identity before "
            "the owner has access. Nothing is lost.",
        )
    if code == "team_locked_out":
        return NextStep(code, f'Nobody holds the key of the team vault "{name}" any more. Its items cannot be read.')
    prefix = "SVTR2-" if shows_newer_format(vault) else "SVTR1-"
    return NextStep(
        code,
        f'The team vault "{name}" can be opened with its recovery key (it starts with {prefix}).',
        escrow_recover_command(vault),
    )


def escrow_recover_command(vault: Mapping[str, Any]) -> str:
    """The command that opens a team vault with its recovery key."""
    # By id, quoted: a name from the service must not reach a line someone pastes into a shell.
    return f"servonaut vault escrow recover --vault {shlex.quote(terminal_safe(vault.get('vault_id') or ''))}"


def _holder_labels(vault: Mapping[str, Any]) -> list[str]:
    """The key holders who can be named; empty when none can."""
    return [terminal_safe(holder) for holder in holder_names(vault) if holder]


def _name_list(holders: list[str]) -> str:
    named, more = holders[:_NAMED_HOLDERS], len(holders) - _NAMED_HOLDERS
    if more > 0:
        return f"{', '.join(named)} and {more} more"
    return " and ".join(named)


def _held_message(name: str, vault: Mapping[str, Any]) -> str:
    holders = _holder_labels(vault)
    if not holders:
        return (
            f'You cannot open the team vault "{name}" with your new vault identity, but a member still can. '
            "Servonaut could not read who that is. Refresh before you change anything in the team. "
            "Nothing is lost."
        )
    single = len(holders) == 1
    promote = holders[0] if single else "one of them"
    # Only the team's owner can make a member an admin.
    if vault.get("my_role") == "owner":
        ask = (f"Make {promote} an admin of the team. "
               "Servonaut may first ask you to approve your own earlier vault identity.")
    else:
        ask = f"Ask the team's owner to make {promote} an admin."
    needy = holders[0] if single else "Whoever becomes admin"
    return (
        f'You cannot open the team vault "{name}" with your new vault identity, but {_name_list(holders)} '
        f"still can. {ask} Their Servonaut then approves your new identity and gives you access again. "
        f"{needy} needs a device that still works, or their own recovery key. Nothing is lost."
    )


def _support_message(name: str, vault: Mapping[str, Any]) -> str:
    """The only key holders were reported: the owner can still take the access from one of them."""
    holders = _holder_labels(vault)
    if not holders:
        opening, them = "A member still can", "that member"
    elif len(holders) == 1:
        opening, them = f"{holders[0]} still can", holders[0]
    else:
        opening, them = f"{_name_list(holders)} still can", "one of them"
    if vault.get("my_role") == "owner":
        way = (f"make {them} an admin of the team, let them approve your new vault identity and give you "
               "access, accept it after comparing safety numbers")
    else:
        way = (f"ask the team's owner to make {them} an admin and to take the access from them (only the "
               "owner can accept it)")
    vault_id = terminal_safe(vault.get("vault_id") or "")
    return (
        f'You cannot open the team vault "{name}" with your new vault identity. {opening}, but the vault '
        f"identity was reported as compromised. Nobody there may reset it yet: {way}, then change the vault "
        f"key right away (`servonaut vault rotate --vault {vault_id}`). That needs a device of theirs that "
        "still works, or their own recovery key. Nothing is lost so far."
    )


def is_awaiting_access(vault: Mapping[str, Any], switch: Optional[Format2Switch] = None) -> bool:
    """A team vault this member may read but holds no key for yet.

    Viewers never read team vault items, so they are not waiting for anything.
    """
    # What a vault of a newer format shows of grants says nothing about them.
    return (
        not needs_app_update(vault, switch)
        and vault.get("kind") == "team"
        and vault.get("my_grant") is None
        and vault.get("my_role") in {"owner", "admin", "member"}
    )
