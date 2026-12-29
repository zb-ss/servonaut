"""What the Vault screen says about a vault this user cannot open."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Optional

from servonaut.i18n import tr, trc, trn
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.onboarding import HOLDER_NEEDS_SUPPORT, escrow_recover_command
from servonaut.services.vault.app_update import NEEDS_UPDATE
from servonaut.services.vault.chain import FORMAT_TWO
from servonaut.services.vault.errors import CONTACT_URL
from servonaut.services.vault.start_over import can_discard, holder_names, shows_newer_format

Show = Callable[[object], str]

_STATE_WORDS = {
    "open": trc("vault state", "open"),
    "cannot_open": trc("vault state", "cannot be opened"),
    "recovery_key": trc("vault state", "recovery key only"),
    "held_by_member": trc("vault state", "held by a member"),
    "waiting": trc("vault state", "waiting for access"),
    "no_access": trc("vault state", "no access"),
    "needs_update": trc("vault state", "needs a newer Servonaut"),
    "service_fault": trc("vault state", "service fault"),
}
_PERSONAL_SENTENCES = {
    NEEDS_UPDATE: tr("Your personal vault uses the new vault format. Update Servonaut on this computer to open it."),
    "start_over": tr(
        "Your personal vault cannot be opened any more: as far as the Servonaut service knows, no device "
        "and no recovery key holds its key. "
        "To start over with an empty vault, choose Start over on the Vault screen; the items in the old one "
        "are lost."
    ),
    "keep_vault_recovery_key": tr(
        "Your personal vault can only be opened with its own recovery key (it starts with SVTR1-). "
        "The key still works, but Servonaut cannot yet open a personal vault with it after an identity "
        "reset. Keep the key and the vault if you want to wait until it can."
    ),
    "vault_state_unknown": tr(
        "Your personal vault cannot be opened on this computer, and the Servonaut service does not say "
        "whether anything else can still open it. Nothing was changed. "
        "Try again later, or update Servonaut."
    ),
    "vault_cannot_be_removed": tr(
        "Your personal vault cannot be opened any more, and this Servonaut service cannot remove a "
        "vault yet. Try again later."
    ),
    "vault_reset_pending": tr(
        "Your personal vault cannot be opened on this computer, and a reset of your vault identity is "
        "waiting. Finish or cancel the reset first."
    ),
}
# The sentences above that name a recovery key, naming the vault recovery key.
_NEWER_PERSONAL_SENTENCES = {
    "start_over": tr(
        "Your personal vault cannot be opened any more: as far as the Servonaut service knows, no device "
        "and no vault recovery key holds its key. "
        "To start over with an empty vault, choose Start over on the Vault screen; the items in the old one "
        "are lost."
    ),
    "keep_vault_recovery_key": tr(
        "Your personal vault can only be opened with its own vault recovery key (it starts with SVTR1-). "
        "The key still works, but Servonaut cannot yet open a personal vault with it after an identity "
        "reset. Keep the key and the vault if you want to wait until it can."
    ),
}
# How many key holders are named before the rest are only counted.
_NAMED_HOLDERS = 2


def unopenable_sentence(exc: BaseException, *, newer: bool = False) -> Optional[str]:
    """The sentence for a refusal to use the personal vault; ``None`` for any other failure.

    With *newer* the sentences name the vault recovery key.
    """
    if not isinstance(exc, PersonalVaultUnopenable):
        return None
    problem = exc.problem or ""
    if newer and problem in _NEWER_PERSONAL_SENTENCES:
        return _NEWER_PERSONAL_SENTENCES[problem]
    return _PERSONAL_SENTENCES.get(problem)


def installation_sentence() -> str:
    """Said where this app reads the newer format and a library here is too old for it."""
    return tr(
        "This installation can't open vaults that use stronger encryption: one of its libraries is too old. "
        "Your other vaults work as before. Install Servonaut again from the current package to open all of them.")


def service_fault_sentence(vault: Mapping[str, Any], show: Show) -> str:
    """Said where the service asks an app that reads a vault's format to update."""
    if vault.get("kind") == "personal":
        return tr(
            "The Servonaut service describes your personal vault in a way that does not fit this version of "
            "Servonaut. That is a fault of the service, not of this computer. Nothing was read or changed. Your "
            "other vaults work as before. If this does not go away, contact support at {url}.", url=CONTACT_URL)
    name = vault.get("name") or tr("Unnamed vault")
    return tr(
        "The Servonaut service describes the team vault “{vault}” in a way that does not fit this version of "
        "Servonaut. That is a fault of the service, not of this computer. Nothing was read or changed. Your "
        "other vaults work as before. If this does not go away, contact support at {url}.",
        url=CONTACT_URL, vault=show(name))


def _later_format(vault: Mapping[str, Any]) -> bool:
    return type(vault.get("format")) is int and vault["format"] > FORMAT_TWO


def unfinished_sentence(vault_id: str, *, waiting: bool, newer: bool = False) -> str:
    """What to say of a vault shown as recovered with its key not changed; *waiting*: identities to approve.

    With *newer* the button is named, not the command.
    """
    finish = tr(
        "The service shows this vault as recovered with its vault recovery key, with its key not changed yet. "
        "Choose Recover this vault to finish.") if newer else tr(
        "The service shows this vault as recovered with its recovery key, with its key not changed yet. "
        "Finish with `servonaut vault escrow recover --vault {vault}`.", vault=vault_id)
    if not waiting:
        return finish
    first = tr(
        "This vault cannot be opened on this computer until a vault identity is approved. "
        "Choose Process grants (g) to compare its safety number.")
    return f"{first} {finish}"


def state_word(state: str, *, newer: bool = False) -> str:
    """The word for a ``vault_state`` code; with *newer* it says which recovery key."""
    if newer and state == "recovery_key":
        return trc("vault state", "vault recovery key only")
    return _STATE_WORDS[state]


def _newer_personal_sentence(code: str, vault: Mapping[str, Any], newer: bool) -> Optional[str]:
    """What is said of a closed personal vault of the newer format; the command is named while it is off."""
    if vault.get("kind") != "personal" or not shows_newer_format(vault):
        return None
    if code == "start_over":
        if newer:
            return tr(
                "Your personal vault cannot be opened any more: as far as the Servonaut service knows, no "
                "device and no vault recovery key holds its key. To start over with an empty vault, choose "
                "Start over; the items in the old one are lost.")
        return tr(
            "Your personal vault cannot be opened any more: as far as the Servonaut service knows, no device "
            "and no recovery key holds its key. To start over with an empty vault, run `servonaut vault "
            "start-over` in a terminal; the items in the old one are lost.")
    if code != "keep_vault_recovery_key":
        return None
    if newer:
        return _newer_keep_sentence(vault)
    if not can_discard(vault):
        return tr(
            "Your personal vault can only be opened with its own recovery key (it starts with SVTR2-). "
            "Servonaut cannot open this vault with that recovery key after an identity reset yet. A later "
            "version may be able to. If you want to wait for it, keep the vault.")
    return tr(
        "Your personal vault can only be opened with its own recovery key (it starts with SVTR2-). "
        "Servonaut cannot open this vault with that recovery key after an identity reset yet. A later "
        "version may be able to. If you want to wait for it, keep the vault. If you no longer have the "
        "key, you can start over with an empty vault: run `servonaut vault start-over` in a terminal.")


def _newer_keep_sentence(vault: Mapping[str, Any]) -> str:
    """Keeping a newer personal vault, where the newer format is on."""
    if not can_discard(vault):
        return tr(
            "Your personal vault can only be opened with its own vault recovery key (it starts with SVTR2-). "
            "Servonaut cannot open this vault with that key after an identity reset yet. A later version may "
            "be able to. If you want to wait for it, keep the vault.")
    return tr(
        "Your personal vault can only be opened with its own vault recovery key (it starts with SVTR2-). "
        "Servonaut cannot open this vault with that key after an identity reset yet. A later version may "
        "be able to. If you want to wait for it, keep the vault. If you no longer have the key, you can "
        "start over with an empty vault: choose Start over.")


def blocked_sentence(code: str, vault: Mapping[str, Any], show: Show, *, newer: bool = False) -> str:
    """The sentence for a ``vault_problem`` code; *show* makes service names safe to display.

    With *newer* the sentences name the vault recovery key and the identity recovery key.
    """
    if newer and code == NEEDS_UPDATE and not _later_format(vault):
        return installation_sentence()  # an update would not help
    newer_format = _newer_personal_sentence(code, vault, newer)
    if newer_format is not None:
        return newer_format
    if code == "keep_vault_recovery_key" and can_discard(vault):
        if newer:
            return tr(
                "Your personal vault can only be opened with its own vault recovery key (it starts with "
                "SVTR1-). The key still works, but Servonaut cannot yet open a personal vault with it after "
                "an identity reset. Keep the key and the vault if you want to wait until it can. If you no "
                "longer have the key, you can start over with an empty vault: choose Start over on the "
                "Vault screen.")
        return tr(
            "Your personal vault can only be opened with its own recovery key (it starts with SVTR1-). "
            "The key still works, but Servonaut cannot yet open a personal vault with it after an identity "
            "reset. Keep the key and the vault if you want to wait until it can. If you no longer have the "
            "key, you can start over with an empty vault: choose Start over on the Vault screen.")
    if code == "start_over" and vault.get("my_grant") is not None:
        return tr(
            "Your personal vault cannot be opened by this version of Servonaut: your vault identity holds a "
            "recovered key to it that this version cannot use. Keep the vault if you want to wait for one that "
            "can. To start over with an empty vault instead, choose Start over on the Vault screen; the items "
            "in the old one are lost.")
    if code == NEEDS_UPDATE and vault.get("kind") != "personal":
        team = show(vault.get("name") or tr("Unnamed vault"))
        return tr('The team vault "{vault}" uses the new vault format. Update Servonaut on this computer to open it.',
                  vault=team)
    if newer and code in _NEWER_PERSONAL_SENTENCES:
        return _NEWER_PERSONAL_SENTENCES[code]
    if code in _PERSONAL_SENTENCES:
        return _PERSONAL_SENTENCES[code]
    name = show(vault.get("name") or tr("Unnamed vault"))
    if code == "held_by_member":
        return _held_sentence(name, vault, show, newer)
    if code == HOLDER_NEEDS_SUPPORT:
        return _support_sentence(name, vault, show, newer)
    if code == "team_owner_escrow":
        if newer:
            return tr(
                'You cannot open the team vault "{vault}" with your new vault identity. The team\'s owner '
                "can recover it with the vault recovery key and then approve your new identity. Ask them to "
                "do that. Nothing is lost.",
                vault=name,
            )
        return tr(
            'You cannot open the team vault "{vault}" with your new vault identity. The team\'s owner can '
            "recover it with the vault's recovery key and then approve your new identity. Ask them to do "
            "that. Nothing is lost.",
            vault=name,
        )
    if code == "team_via_owner":
        return tr(
            'You cannot open the team vault "{vault}" with your new vault identity. Only an admin whose vault '
            "identity was reported compromised can help: they give the team's owner access first, then the "
            "owner changes the vault key and approves you. That admin mustn't reset their identity before "
            "the owner has access. Nothing is lost.",
            vault=name,
        )
    if code == "team_locked_out":
        return tr('Nobody holds the key of the team vault "{vault}" any more. Its items cannot be read.', vault=name)
    command = escrow_recover_command(vault)
    if newer and vault.get("my_role") == "owner":  # the screen offers its owner the button
        said = tr(
            'The team vault "{vault}" can be opened with its vault recovery key (it starts with SVTR1-): '
            "choose Recover this vault.", vault=name)
    else:
        said = tr(
            'The team vault "{vault}" can be opened with its vault recovery key (it starts with SVTR1-): run '
            "{command} in a terminal.",
            vault=name, command=command,
        ) if newer else tr(
            'The team vault "{vault}" can be opened with its recovery key (it starts with SVTR1-): run '
            "{command} in a terminal.",
            vault=name, command=command,
        )
    return said.replace("SVTR1-", "SVTR2-") if shows_newer_format(vault) else said


def _holder_labels(vault: Mapping[str, Any], show: Show) -> list[str]:
    """The key holders who can be named; empty when none can."""
    return [show(name) for name in holder_names(vault) if name]


def _held_sentence(vault_name: str, vault: Mapping[str, Any], show: Show, newer: bool) -> str:
    holders = _holder_labels(vault, show)
    if not holders:
        return tr(
            'You cannot open the team vault "{vault}" with your new vault identity, but a member still can. '
            "Servonaut could not read who that is. Refresh before you change anything in the team. "
            "Nothing is lost.",
            vault=vault_name,
        )
    if len(holders) == 1:
        needs = (
            tr("{name} needs a device that still works, or their own identity recovery key.", name=holders[0])
            if newer else
            tr("{name} needs a device that still works, or their own recovery key.", name=holders[0]))
    else:
        needs = (
            tr("Whoever becomes admin needs a device that still works, or their own identity recovery key.")
            if newer else
            tr("Whoever becomes admin needs a device that still works, or their own recovery key."))
    if vault.get("my_role") == "owner":
        ways = _owner_sentence(vault_name, holders)
    else:
        ways = _ask_the_owner_sentence(vault_name, holders)
    return f"{ways} {needs} {tr('Nothing is lost.')}"


def _owner_sentence(vault_name: str, holders: list[str]) -> str:
    if len(holders) == 1:
        return tr(
            'You cannot open the team vault "{vault}" with your new vault identity, but {name} still can. '
            "Make {name} an admin of the team. Servonaut may first ask you to approve your own earlier "
            "vault identity. Their Servonaut then approves your new identity and gives you access again.",
            vault=vault_name, name=holders[0],
        )
    return tr(
        'You cannot open the team vault "{vault}" with your new vault identity, but {names} still can. '
        "Make one of them an admin of the team. Servonaut may first ask you to approve your own earlier "
        "vault identity. Their Servonaut then approves your new identity and gives you access again.",
        vault=vault_name, names=_name_list(holders),
    )


def _ask_the_owner_sentence(vault_name: str, holders: list[str]) -> str:
    """For an admin: only the team's owner can make a member an admin."""
    if len(holders) == 1:
        return tr(
            'You cannot open the team vault "{vault}" with your new vault identity, but {name} still can. '
            "Ask the team's owner to make {name} an admin. Their Servonaut then approves your new identity "
            "and gives you access again.",
            vault=vault_name, name=holders[0],
        )
    return tr(
        'You cannot open the team vault "{vault}" with your new vault identity, but {names} still can. '
        "Ask the team's owner to make one of them an admin. Their Servonaut then approves your new "
        "identity and gives you access again.",
        vault=vault_name, names=_name_list(holders),
    )


def _support_sentence(vault_name: str, vault: Mapping[str, Any], show: Show, newer: bool) -> str:
    """The only key holders were reported: the owner can still take the access from one of them."""
    holders = _holder_labels(vault, show)
    if not holders:
        opening = tr("A member still can, but their vault identity was reported as compromised.")
        them = tr("that member")
    elif len(holders) == 1:
        opening = tr("{name} still can, but their vault identity was reported as compromised.", name=holders[0])
        them = holders[0]
    else:
        opening = tr("{names} still can, but their vault identities were reported as compromised.",
                     names=_name_list(holders))
        them = tr("one of them")
    if vault.get("my_role") == "owner":
        way = tr("Nobody there may reset it yet: make {name} an admin of the team, let them approve your new "
                 "vault identity and give you access, and accept it after comparing safety numbers.", name=them)
    else:
        way = tr("Nobody there may reset it yet: ask the team's owner to make {name} an admin and to take the "
                 "access from them (only the owner can accept it).", name=them)
    change = (
        tr("Then choose Change vault key right away. That needs a device of theirs that still works, or their "
           "own identity recovery key. Nothing is lost so far.")
        if newer else
        tr("Then change the vault key right away (`servonaut vault rotate --vault {vault}`). That needs a "
           "device of theirs that still works, or their own recovery key. Nothing is lost so far.",
           vault=show(vault.get("vault_id") or "")))
    first = tr('You cannot open the team vault "{vault}" with your new vault identity.', vault=vault_name)
    return f"{first} {opening} {way} {change}"


def _name_list(holders: list[str]) -> str:
    named, more = holders[:_NAMED_HOLDERS], len(holders) - _NAMED_HOLDERS
    if more > 0:
        return trn(
            "{first}, {second} and {count} more", "{first}, {second} and {count} more",
            count=more, first=named[0], second=named[1],
        )
    return tr("{first} and {second}", first=named[0], second=named[1])
