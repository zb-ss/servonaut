"""A read of a vault that takes part in the newer vault format.

:func:`takes_newer_path` is the one place that says which of the two reads an
answer gets; without the switch, and for a vault that never showed anything of
the newer format, the read stays the one of the first format.  A vault read the
newer way can be verified here, its items read and written and members given
access; for the rest :func:`refusal` says that it is not built yet.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ..format2_switch import Format2Switch
from . import crypto
from .chain import FORMAT_ONE, OwnIdentity, VaultRefused, VerifiedChain
from .errors import VaultUserError, vault_format_message
from .reported_holder import signed_key_refusal

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

_NOT_YET = (
    "this vault uses the new vault format: this version of Servonaut cannot change its vault key, "
    "upgrade it or use a recovery key for it yet"
)

logger = logging.getLogger(__name__)


def takes_newer_path(vault: Mapping[str, Any], *, switch: Format2Switch, state: Any) -> bool:
    """Whether the answer, or what is stored about the vault, is of the newer format."""
    if not switch.ready:
        return False
    versions = vault.get("versions") or ()
    if any(isinstance(row, Mapping) and row.get("key_commitment") is not None for row in versions):
        return True
    # How a service marks the older part of a newer vault.
    if vault.get("format", FORMAT_ONE) != FORMAT_ONE:
        return True
    grant = vault.get("my_grant")
    if isinstance(grant, Mapping) and grant.get("update_required") not in (None, False):
        return True
    vault_id, data = str(vault.get("vault_id")), state.load()
    if vault_id in data.get("discarded_vaults", ()):
        return True
    heads = data.get("vault_heads_v2", {})
    if not isinstance(heads, Mapping):
        return True  # damaged: the newer read says so
    head = heads.get(vault_id)
    return head is not None and (not isinstance(head, Mapping) or head.get("format") != FORMAT_ONE)


def refusal(switch: Format2Switch) -> VaultUserError:
    """Why something cannot be done with a vault read the newer way."""
    if not switch.usable():
        return VaultUserError(vault_format_message("vault_format_2", missing_library=True))
    return VaultUserError(_NOT_YET)


def read_newer(
    client: TeamVaultClient, vault: Mapping[str, Any], *, vault_id: str,
    identities: Mapping[str, Any], pinned_before: Mapping[str, Any], trusted: Mapping[str, bytes],
) -> VerifiedChain:
    """The verified head, stored; raises what the first read raises for the same cause.

    *identities* are the listed ones that count (none for a personal vault),
    *pinned_before* those pinned before this answer and *trusted* the ids that
    may have signed a version.
    """
    personal = str(vault.get("scope", "")).startswith("user:")
    me = own_identity(client)
    if personal and me is None:
        # What a locked app says of the first format too.
        raise crypto.UnknownSignerError("vault version creator is not pinned")
    signed = client._reader.signed_ids(vault, vault_id=vault_id, identities=pinned_before)
    held_back = client.roster.see(
        vault, personal=personal, pinned_before=frozenset(pinned_before), signed=signed)
    creators = set(trusted) - held_back
    client._makers_read[vault_id] = frozenset(creators)
    sent_header = client._switch.usable()
    accepted = () if me is None else client._state.accepted_records(vault_id, me.user_id)
    try:
        chain = client._reader.read(
            vault, vault_id=vault_id, identities=identities, trusted_ids=creators, me=me,
            sent_header=sent_header, accepted=accepted)
    except VaultRefused as exc:
        if exc.code == "current_version" and _is_behind(vault):
            from .team_vault_client import VaultChainAheadError

            raise VaultChainAheadError("vault current version does not match its signed chain") from exc
        if exc.code != "creator_not_pinned":
            raise

        def check() -> None:
            """A broken chain says so before anybody is asked about anything."""
            client._reader.unpinned(
                vault, vault_id=vault_id, identities=identities,
                offered_ids=creators | set(exc.identity_ids) | {record.identity_id for record in accepted},
                me=me, sent_header=sent_header)

        _say_who_signed(client, vault, vault_id, identities, set(exc.identity_ids), check)
        raise
    # A chain that is only the older part settles nothing.
    if not chain.update_needed:
        client._settle_key_change(vault, [
            {"version": row.version, "creator_identity_id": row.creator_identity_id} for row in chain.versions
        ])
        _settle_removal_note(client, vault, chain)
        if accepted:
            _forget_accepted(client, vault_id, me.user_id, identities, accepted)
    return chain


def recovered_elsewhere(vault: Mapping[str, Any], me_id: str | None) -> bool:
    """Whether the grant of the current version is one we gave ourselves for a key another identity made.

    Only a recovery leaves that behind, so a read that does not believe the
    maker says how to finish it rather than whom to approve.
    """
    grant, current = vault.get("my_grant"), vault.get("current_version")
    if me_id is None or not isinstance(grant, Mapping):
        return False
    if (grant.get("granter_identity_id"), grant.get("version")) != (me_id, current):
        return False
    return any(
        isinstance(row, Mapping) and row.get("version") == current and row.get("creator_identity_id") != me_id
        for row in vault.get("versions") or ())


def _forget_accepted(
    client: TeamVaultClient, vault_id: str, user_id: int, identities: Mapping[str, Any], accepted: Any,
) -> None:
    """Once every identity behind the accepted records is approved the ordinary way, the note goes."""
    listed = [identities.get(record.identity_id) for record in accepted]
    if all(isinstance(wire, Mapping) and client._pins.is_pinned(wire) and not client.roster.waits(wire)
           for wire in listed):
        client._state.drop_recovery_accepted(vault_id, user_id, only=accepted)


def _settle_removal_note(client: TeamVaultClient, vault: Mapping[str, Any], chain: Any) -> None:
    """A change whose answer, or the read after it, got lost is found here. Never stops the read."""
    user_id = client._signed_in_user()
    if user_id is None:
        return
    try:
        client._state.settle_noted_removal(chain, user_id=user_id, records=vault.get("escrow"))
    except Exception as exc:  # noqa: BLE001 - the next reading settles it
        logger.warning("A change of the vault key was not noted: %s", type(exc).__name__)


def _say_who_signed(
    client: TeamVaultClient, vault: Mapping[str, Any], vault_id: str,
    identities: Mapping[str, Any], missing: set[str], check: Any,
) -> None:
    """Raise what says best why these creators do not count; return if nothing does."""
    from .team_vault_client import VaultIdentityApprovalNeeded, VaultKeyReportedError

    if missing <= client._candidates(vault).keys():
        check()
        raise VaultIdentityApprovalNeeded(vault_id, client._blocking(vault))
    if missing <= identities.keys():
        check()
    why = signed_key_refusal(vault, missing, later=client._switch.ready)
    if why is not None:
        raise VaultKeyReportedError(why)
    if vault["versions"][-1].get("creator_identity_id") in missing:
        raise crypto.UnknownSignerError("vault version creator is not pinned")


def own_identity(client: TeamVaultClient) -> OwnIdentity | None:
    """The unlocked identity of this computer; None while it is locked."""
    from .team_vault_client import identity_encryption_secret, identity_signing_seed

    local = getattr(client._identity_store, "identity", None)
    if local is None:
        return None
    return OwnIdentity(
        str(local.identity_id), int(local.user_id), bytes(identity_signing_seed(local)),
        bytes(identity_encryption_secret(local)))


def _is_behind(vault: Mapping[str, Any]) -> bool:
    """Whether the answer's current version is older than its own chain: a read over a rotation."""
    current = vault.get("current_version")
    return type(current) is int and current < len(vault.get("versions") or ())
