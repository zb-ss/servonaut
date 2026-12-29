"""What the Vault screen says before an identity reset, and after one that was not taken."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Callable

from servonaut.i18n import tr, trn
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.vault.reset_impact import (
    MembersOnly,
    ResetImpact,
    VaultAtStake,
    request_was_refused,
)
from servonaut.utils.markup import literal

Scrub = Callable[[object], str]


def _quoted(name: str, scrub: Scrub) -> str:
    return f'"{scrub(name)}"'


def _names(names: tuple[str, ...], scrub: Scrub) -> str:
    return ", ".join(_quoted(name, scrub) for name in names)


def _waiting(vault: VaultAtStake, scrub: Scrub) -> str:
    return _names(vault.waiting, scrub) or tr("nobody yet")


def _holders(vault: VaultAtStake, scrub: Scrub) -> str:
    return _names(vault.reported_holders, scrub) or tr("one other member")


def _clause(vault: VaultAtStake, scrub: Scrub) -> str:
    if vault.others_reported:
        return tr("besides you only {who} can open {vault}, whose vault identity was reported as well "
                  "(waiting for access: {names})",
                  who=_holders(vault, scrub), vault=_quoted(vault.name, scrub), names=_waiting(vault, scrub))
    return tr("you are the only member who can open {vault} (waiting for access: {names})",
              vault=_quoted(vault.name, scrub), names=_waiting(vault, scrub))


def let_in_message(impact: ResetImpact, scrub: Scrub) -> str:
    """The next step for an identity that has to be reset while a team may depend on it."""
    if impact.team_vaults:
        vaults = "; ".join(_clause(vault, scrub) for vault in impact.team_vaults)
        return tr("Your vault identity was reported compromised. Do not reset it yet: {vaults}. Let someone "
                  "else into each of these first, then reset it.", vaults=vaults)
    if not impact.unchecked:
        return tr("Your vault identity was reported compromised. Before you reset it, make sure someone else "
                  "can open your team vaults: this could not be checked.")
    return tr("Your vault identity was reported compromised. Before you reset it, make sure someone else can "
              "open your team vaults {names}: this could not be checked.",
              names=_names(impact.unchecked, scrub))


def _doubt_line(doubt: str, newer: bool) -> str:
    """Why a recovery key is not counted as a way back."""
    if newer:
        return _newer_doubt_line(doubt)
    if doubt == "owner_only":
        return tr("Only the owner of the vault can use its recovery key.")
    if doubt == "own_keys":
        return tr("Its recovery key can be used only once your keys are published: `servonaut vault status` "
                  "publishes them.")
    if doubt == "unconfirmed":
        return tr("Its recovery key may not open it: this computer cannot confirm that it does.")
    return tr("Its recovery key may not open it: it may not have the vault's current key yet.")


def _newer_doubt_line(doubt: str) -> str:
    """The same, naming the vault recovery key where the newer format is on."""
    if doubt == "owner_only":
        return tr("Only the owner of the vault can use its vault recovery key.")
    if doubt == "own_keys":
        return tr("Its vault recovery key can be used only once your keys are published: `servonaut vault status` "
                  "publishes them.")
    if doubt == "unconfirmed":
        return tr("Its vault recovery key may not open it: this computer cannot confirm that it does.")
    return tr("Its vault recovery key may not open it: it may not have the vault's current key yet.")


def _vault_lines(vault: VaultAtStake, scrub: Scrub, newer: bool = False) -> list[str]:
    """What is at stake with one vault, the loss itself first."""
    name = _quoted(vault.name, scrub)
    lines = []
    if vault.others_reported:
        lines.append(tr("{vault}: after the reset only {who} could still open it, and that vault identity was "
                        "reported compromised.", vault=name, who=_holders(vault, scrub)))
    elif vault.recovery_key_unsure or vault.recovery_keys_at_risk:
        lines.append(tr("{vault}: no other member can open it.", vault=name))
    else:
        lines.append(tr("{vault}: you are the only one who can open it. After the reset its items are lost for "
                        "the whole team.", vault=name))
    if vault.recovery_key_unsure:
        lines.append(_doubt_line(vault.recovery_key_doubt, newer))
    if vault.recovery_keys_at_risk:
        lines.append(tr("This reset can also remove the vault recovery keys you made.") if newer
                     else tr("This reset can also remove the recovery keys you made."))
    lines.append(tr("Waiting for access: {names}", names=_waiting(vault, scrub)))
    return lines


def _recovery_only_line(vault: VaultAtStake, scrub: Scrub, newer: bool) -> str:
    if newer:
        return tr("{vault}: after the reset you can open it only with its vault recovery key. Have that printed "
                  "key at hand.", vault=_quoted(vault.name, scrub))
    return tr("{vault}: after the reset you can open it only with its recovery key. Have that printed "
              "key at hand.", vault=_quoted(vault.name, scrub))


def _members_only_line(vault: MembersOnly, scrub: Scrub) -> str:
    name = scrub(vault.name)
    if vault.recovery_key:
        return tr("“{vault}”: after the reset only members can open it. To get back in, make one of them an "
                  "admin, or use its vault recovery key.", vault=name)
    return tr("“{vault}”: after the reset only members can open it. To get back in, make one of them an admin.",
              vault=name)


def _general_lines(impact: ResetImpact, scrub: Scrub, newer: bool = False) -> list[str]:
    lines = [_recovery_only_line(vault, scrub, newer) for vault in impact.recovery_only]
    lines += [_members_only_line(vault, scrub) for vault in impact.members_only]
    if impact.unchecked:
        lines.append(tr("Could not check who else can open: {names}. Do not rely on anyone else having the key.",
                        names=_names(impact.unchecked, scrub)))
    if not impact.complete:
        lines.append(tr("Could not check all your team vaults. Where you are the only one who can open one, its "
                        "items are lost for the whole team."))
    if impact.personal_vault_needs_update:
        lines.append(tr("Your personal vault uses the new vault format. Update Servonaut on this computer before "
                        "you reset: a newer version may still open it."))
    elif impact.has_personal_vault is not False:
        lines.append(tr("Your personal vault: its items cannot be opened after the reset. Choose Start over on "
                        "the Vault screen to get a new, empty one."))
    if impact.personal_vault_newer:
        lines.append(
            tr("Servonaut cannot open it with its vault recovery key after an identity reset yet either. A "
               "later version may be able to. If you want to wait for it, keep the vault.")
            if newer else
            tr("Servonaut cannot open it with its recovery key after an identity reset yet either. A "
               "later version may be able to. If you want to wait for it, keep the vault."))
    return lines


_NAMED_DEVICES = 3


def device_lines(devices: object, scrub: Scrub, newer: bool = False) -> list[str]:
    """What to try first, and which devices still hold the identity; asked for "I lost every device".

    ``()`` when the question does not arise; anything that is not a list means
    the devices could not be read.
    """
    if devices == ():
        return []
    lines = [
        tr("If you still have your identity recovery key (it starts with SVRK1-), cancel and use Recover: "
           "nothing is lost.")
        if newer else
        tr("If you still have your recovery key (it starts with SVRK1-), cancel and use Recover: nothing "
           "is lost.")
    ]
    if not isinstance(devices, list):
        return [*lines, tr("Could not read which devices still hold your vault identity.")]
    holding = [device for device in devices if isinstance(device, Mapping) and device.get("status") == "active"]
    if not holding:
        return [*lines, tr("No device holds your vault identity any more.")]
    # The ones used last are the ones a person is most likely to still have.
    holding.sort(key=lambda device: str(device.get("last_seen_at") or ""), reverse=True)
    names = ", ".join(scrub(device.get("name") or tr("Unnamed")) for device in holding[:_NAMED_DEVICES])
    more = len(holding) - _NAMED_DEVICES
    if more > 0:
        names = trn("{names} and {count} more", "{names} and {count} more", count=more, names=names)
    return [
        *lines,
        trn("{count} device still holds your vault identity: {names}.",
            "{count} devices still hold your vault identity: {names}.", count=len(holding), names=names),
        tr("If one of them still works, cancel and use Add device: nothing is lost. The reset signs them out."),
    ]


def description_lines(
    impact: ResetImpact, vault: VaultAtStake | None, scrub: Scrub, newer: bool = False,
) -> list[str]:
    """The dialog's text. A short terminal shows only the first lines, so the vault asked about leads."""
    if vault is None:
        return [tr("This starts a replacement identity request."), *_general_lines(impact, scrub, newer)]
    lines = _vault_lines(vault, scrub, newer)
    if newer and vault.may_make_recovery_key:
        lines.append(tr("To keep it, cancel and let somebody else in first with Process grants, or make a "
                        "recovery key with New recovery key."))
    else:
        lines.append(tr("To keep it, cancel and let somebody else in first with Process grants."))
    if len(impact.team_vaults) > 1:
        lines.append(tr("Team vaults at stake, each asked about in turn: {names}",
                        names=_names(tuple(other.name for other in impact.team_vaults), scrub)))
    return [*lines, *_general_lines(impact, scrub, newer)]


def _dialog(
    impact: ResetImpact, vault: VaultAtStake | None, scrub: Scrub, devices: object, newer: bool,
    exposed: bool,
) -> ConfirmActionScreen:
    described = description_lines(impact, vault, scrub, newer)
    # The vault that would be lost stays first; what avoids the reset comes right after it.
    first = len(_vault_lines(vault, scrub)) if vault is not None else 0
    lines = [*described[:first], *device_lines(devices, scrub, newer), *described[first:]]
    if exposed:
        lines.append(tr("Afterwards your identity can be used with stronger encryption."))
    return ConfirmActionScreen(
        tr("Reset vault identity"), literal("\n".join(lines)),
        [tr("Existing team grants require approval again.")],
        vault.confirm_word if vault else "RESET", tr("Reset"), severity="danger",
        consequences_label=tr("Good to know:"),
    )


async def confirm_reset(
    app: Any, impact: ResetImpact, scrub: Scrub, *, devices: object = (), newer: bool = False,
    exposed: bool = False,
) -> bool:
    """Ask; a vault that would be lost for its team is confirmed by typing its name, one by one."""
    # A team vault that could not be checked is asked about like one that would be lost.
    blind = impact.team_vaults and (impact.unchecked or not impact.complete)
    for vault in (*impact.team_vaults, None) if blind else impact.team_vaults or (None,):
        if not await app.push_screen_wait(_dialog(impact, vault, scrub, devices, newer, exposed)):
            return False
    return True


def spent_recovery_key_message(exc: BaseException, *, newer: bool = False) -> str:
    """What to do with the recovery key shown for a reset request that failed."""
    if newer:
        if request_was_refused(exc):
            return tr("The reset was refused, so the identity recovery key shown just now belongs to nothing: "
                      "destroy your copy.")
        return tr("It is not known whether the reset request arrived. Do not confirm a reset e-mail from this "
                  "attempt: this computer kept nothing of it, and the identity recovery key shown just now is "
                  "not yours.")
    if request_was_refused(exc):
        return tr("The reset was refused, so the recovery key shown just now belongs to nothing: destroy your "
                  "copy.")
    return tr("It is not known whether the reset request arrived. Do not confirm a reset e-mail from this "
              "attempt: this computer kept nothing of it, and the recovery key shown just now is not yours.")


def replaced_recovery_key_message(exc: BaseException, *, newer: bool = False) -> str:
    """Which recovery key to keep after replacing it failed with the new one already written down.

    With *newer* it is named the identity recovery key.
    """
    if newer:
        if request_was_refused(exc):
            return tr("Your identity recovery key was not replaced: the old one still works. Destroy your copy "
                      "of the new one.")
        return tr("It is not known whether your new identity recovery key is in use. Keep the old and the new "
                  "one, and replace the identity recovery key again: after that only the newest one works.")
    if request_was_refused(exc):
        return tr("Your recovery key was not replaced: the old one still works. Destroy your copy of the new one.")
    return tr("It is not known whether your new recovery key is in use. Keep the old and the new one, and replace "
              "the recovery key again: after that only the newest one works.")
