"""Reading a vault whose ordinary read stops at a version a recovery may answer for.

A printed recovery key is taken by a person who may have lost everything this
computer knew.  The vault key it was given can come from an identity the
ordinary read does not believe, which may also have made versions.  Here such a
chain is checked far enough to ask about it; nothing of it is stored.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from . import crypto, recovery_setup
from .chain import AcceptedRecord, OwnIdentity, VaultRefused
from .identity_map import identities_of
from .newer_vault import own_identity
from .owner_tags import listed_tags
from .team_vault_client import (
    TeamVaultClient, VaultIdentityApprovalNeeded, VaultKeyReportedError, current_identity, is_personal_scope,
)

#: What the ordinary read says when it cannot believe the maker of a version.
STOPS = (VaultIdentityApprovalNeeded, VaultKeyReportedError, crypto.UnknownSignerError)


@dataclass
class ProvisionalCase(recovery_setup.Case):
    """A vault as a recovery may ask about it."""

    #: The records only an identity nothing pins has signed.
    only_offered: tuple[AcceptedRecord, ...]
    #: What the ordinary read said; said again when no question can answer it.
    stop: BaseException


async def read(client: TeamVaultClient, vault_id: str) -> recovery_setup.Case:
    """The case of a recovery: the ordinary one, or a provisional one where that read stops."""
    try:
        return await recovery_setup.read_case(client, vault_id)
    except STOPS as stop:
        return provisional(client, vault_id, stop)


def provisional(client: TeamVaultClient, vault_id: str, stop: BaseException) -> ProvisionalCase:
    """Check the answer the read stopped at with the makers it does not believe; else raise *stop*.

    Only one identity can ever be answered for, the one that gave the vault key
    to the recovery key, so two that are not believed leave nothing to ask.
    """
    vault = client.stopped_read(vault_id)
    me = own_identity(client)
    if vault is None or me is None or is_personal_scope(vault):
        raise stop
    identities = identities_of(vault, {})
    trusted = client.stopped_makers(vault_id)
    if trusted is None:  # it stopped before it got to the versions
        raise stop
    with client.identities_of_stop(vault_id):
        return _checked(client, vault, identities=identities, trusted=trusted, me=me, stop=stop)


def _checked(
    client: TeamVaultClient, vault: Mapping[str, Any], *, identities: Mapping[str, Any],
    trusted: frozenset[str], me: OwnIdentity, stop: BaseException,
) -> ProvisionalCase:
    """The provisional case, if it can be asked about; else raise *stop*."""
    vault_id = str(vault.get("vault_id"))
    makers = {
        str(row.get("creator_identity_id")) for row in vault.get("versions") or () if isinstance(row, Mapping)
    }
    try:
        read_of = client._reader.for_recovery(
            vault, vault_id=vault_id, identities=identities, trusted_ids=trusted,
            offered_ids=makers - trusted - {me.identity_id}, me=me, sent_header=client._switch.usable())
    except VaultRefused:
        raise stop from None
    case = ProvisionalCase(
        client, vault, read_of.chain, me, current_identity(client._identity_store), read_of.only_offered, stop)
    if read_of.chain.update_needed or len(makers_not_covered(case, _may_be_tagged(case, identities))) > 1:
        raise stop
    return case


def usable_keys(vault: Mapping[str, Any]) -> list[Any]:
    """The ids of the recovery keys that can open the current vault key, as the service says."""
    access = vault.get("access_recovery")
    named = access.get("escrow_ids") if isinstance(access, Mapping) else None
    if named:
        return list(named) if isinstance(named, list) else []  # anything else names no key
    # Some states name none: a key opens the current version if it was given that one.
    return [
        row.get("escrow_id") for row in vault.get("escrow") or ()
        if isinstance(row, Mapping) and row.get("granted_version") == vault.get("current_version")]


def _may_be_tagged(case: recovery_setup.Case, identities: Mapping[str, Any]) -> set[str]:
    """Identities of one's own that a usable recovery key lists a tag for.

    Only the printed key shows whether a tag holds, so until it is typed such a
    maker may turn out to be covered.
    """
    usable = usable_keys(case.vault)
    listed = {
        identity_id for record in case.records()
        if isinstance(record, Mapping) and record.get("escrow_id") in usable for identity_id in listed_tags(record)}
    return {
        identity_id for identity_id in listed
        if (identities.get(identity_id) or {}).get("user_id") == case.me.user_id}


def makers_not_covered(case: recovery_setup.Case, covered: Collection[str]) -> set[str]:
    """The makers of records only the provisional read verified, without those in *covered*."""
    records = case.only_offered if isinstance(case, ProvisionalCase) else ()
    return {record.identity_id for record in records} - set(covered)
