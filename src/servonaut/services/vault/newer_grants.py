"""Giving and using access in the newer vault format, and the check before a write.

The reads stay in :mod:`.newer_vault`; this module only acts on a chain that was
verified there.  Creating a vault of the newer format is here too, because its
first grant is made like every other one.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from . import crypto
from .identity_map import identities_of
from .chain import FORMAT_TWO, OwnIdentity, TrustedIdentity, VaultRefused, VerifiedChain, trust_identity
from .display import APP_UPDATE_REASON, member_label, own_identity_reported, terminal_safe
from .errors import OWN_IDENTITY_REPORTED, VaultUserError
from .formats import TWO, format_for
from .identity_keys import OwnRecord, PeerState, check_own_record, peer_keys, require_new_use
from .newer_vault import own_identity
from .recovery_key_v2 import require_may_write
from .rewrap_rule import Member, Signers
from .roster_pins import IdentityPinChangedError

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

MEMBER_ROLES = frozenset({"member", "admin", "owner"})


def may_be_sealed_to(entry: Mapping[str, Any], to: TrustedIdentity | None) -> bool:
    """Whether the identity a yes was given to may get the key in the place of this roster entry."""
    return to is not None and entry.get("role") in MEMBER_ROLES and to.user_id == entry.get("user_id")


def left_out(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The row of a member who gets no access until they update, by name."""
    return {"user_id": entry.get("user_id"), "reason": APP_UPDATE_REASON, "name": member_label(entry)}


def awaits_update(vault: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    """Whether this member has no published keys, by their status or their identity."""
    if str(entry.get("status", "")) == "awaiting_update":
        return True
    identity = entry.get("identity")
    if not isinstance(identity, Mapping):
        return False
    listed = (identities_of(vault) or {}).get(str(identity.get("identity_id")))
    return isinstance(listed, Mapping) and listed.get("keys_v2") is None


# --- Using my own access -----------------------------------------------------


def open_key(
    client: TeamVaultClient, vault: Mapping[str, Any], chain: VerifiedChain, granter_wire: Mapping[str, Any] | None,
) -> bytes:
    """The vault key from my grant, checked against the newest version's commitment.

    *granter_wire* is the listed identity that signed the grant, ``None`` for a
    personal vault.  The caller has it pinned, or does not use the key before a
    person approved it.  Its role today does not matter: whoever let me in may
    have left since, and the commitment says whether this is the right key.
    Writing under the key has rules of its own, see :func:`require_write`.
    """
    me = _me(client)
    require_new_use(_exposed(client, me), chain.format)
    _check_own_keys(client, vault, me)
    grant = vault["my_grant"]
    head = chain.head
    if grant.get("version") != head.version:
        from .team_vault_client import VaultStateError

        raise VaultStateError("your access is for an earlier vault key; try again")
    granter = me.public if granter_wire is None else trusted(client, granter_wire)
    try:
        return format_for(head).open_grant(grant, head, granter, me)
    except VaultRefused:
        raise
    except crypto.IntegrityError as exc:
        # The grant is signed, and what it holds is not the key of this version.
        raise VaultRefused("key_mismatch") from exc


# --- Giving access -------------------------------------------------------------


def require_write(client: TeamVaultClient, vault: Mapping[str, Any], chain: VerifiedChain, *, writes_with_key: bool = True,
) -> None:
    """The one check before anything is sealed to the vault key or written under it."""
    me = _me(client)
    user_id, vault_id = me.user_id, chain.vault_id
    if writes_with_key and chain.format == FORMAT_TWO:
        _refuse_key_from_reported(client, vault, chain)
    require_may_write(
        chain, signers(client, vault, me),
        note=client._state.rotation_owed(vault_id, user_id),
        removal=client._state.removal_rotation_owed(vault_id, user_id),
        exposed=_exposed(client, me), writes_with_key=writes_with_key,
        value_format=chain.format if writes_with_key else None,
    )


def _refuse_key_from_reported(client: TeamVaultClient, vault: Mapping[str, Any], chain: VerifiedChain) -> None:
    """Under a key that came from a reported identity nothing is written: the thief may know it."""
    if str(vault.get("scope", "")).startswith("user:"):
        return
    reported = client.roster.reported(vault, identities_of(vault) or {})
    grant = vault.get("my_grant")
    if chain.head.creator_identity_id in reported:
        what = "The vault key was last changed with a vault identity"
    elif isinstance(grant, Mapping) and str(grant.get("granter_identity_id")) in reported:
        what = "Your access to this vault was signed with a vault identity"
    else:
        return
    me = _me(client)
    todo = OWN_IDENTITY_REPORTED if me.identity_id in reported or own_identity_reported(vault, me.user_id) else (
        f"change the vault key first with `servonaut vault rotate --vault {terminal_safe(vault.get('vault_id'))}`"
        if vault.get("my_role") in {"owner", "admin"} else "ask an owner or admin to change the vault key")
    raise VaultUserError(f"{what} that was reported as lost or compromised, so nothing is written under this key: {todo}.")


def recipient(
    client: TeamVaultClient, vault: Mapping[str, Any], entry: Mapping[str, Any], *, pin: bool = True,
) -> TrustedIdentity | None:
    """The pinned identity of *entry* with its verified keys; ``None`` if it may not be given access.

    Call after the person's identity was accepted for this run.  Keys seen for
    the first time are pinned unless *pin* is off; keys that changed or vanished stop the vault.
    """
    shown = entry.get("identity")
    if not isinstance(shown, Mapping) or entry.get("role") not in MEMBER_ROLES:
        return None
    listed = (identities_of(vault) or {}).get(str(shown.get("identity_id")))
    if not isinstance(listed, Mapping) or client.roster.waits(listed) \
            or not client.roster.may_be_given_a_key(vault, shown):
        return None
    try:
        plain = trusted(client, listed)
    except IdentityPinChangedError:
        return None
    if plain.user_id != entry.get("user_id"):
        return None
    pinned = client._state.pinned_keys(plain.user_id, plain.fingerprint)
    seen = peer_keys(listed, plain, pinned=pinned, listed=shown.get("keys_v2"))
    if seen.state is PeerState.NO_KEYS:
        return None
    if seen.state is PeerState.FIRST_SIGHT and pin:
        client._state.pin_keys(plain.user_id, plain.fingerprint, seen.identity.keys_fingerprint)
    return seen.identity


def grant(
    client: TeamVaultClient, chain: VerifiedChain, vault_key: bytes, to: TrustedIdentity,
) -> dict[str, Any]:
    """The signed wire grant of the newest version to *to*."""
    return format_for(chain.head).seal_grant(vault_key, chain.head, to, _me(client))


# --- Making a vault --------------------------------------------------------------


async def creates_newer(client: TeamVaultClient, identity: Any) -> bool:
    """Whether a new vault is made in the newer format: the service takes it and our keys are published."""
    if not (client._switch.ready and client._switch.usable()):
        return False
    response = await client._api.get("/api/v1/vault/identity/me")
    settings = response.get("settings") if isinstance(response, Mapping) else None
    format2 = settings.get("format2") if isinstance(settings, Mapping) else None
    wire = response.get("identity") if isinstance(response, Mapping) else None
    if not isinstance(format2, Mapping) or format2.get("upgrades_enabled") is not True or not isinstance(wire, Mapping):
        return False
    me = _from(identity)
    client._state.learn_exposed(me.fingerprint, wire, signing_key=me.sig_public_key)
    published = client._state.published_keys(me.fingerprint)
    return check_own_record(me, wire, published=published) is OwnRecord.PUBLISHED and not _exposed(client, me)


def is_exposed(client: TeamVaultClient, identity: Any) -> bool:
    """Whether this computer knows *identity* was handed over without the newer protection."""
    return _exposed(client, _from(identity))


def new_vault(vault_id: str | None, scope: str, identity: Any) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """A new id, the first version record and the creator's own grant."""
    me = _from(identity)
    vault_id = vault_id or str(uuid.uuid4())
    made = TWO.new_version(vault_id=vault_id, scope=scope, creator=me)
    return vault_id, made.record, TWO.seal_grant(made.vault_key, made.facts, me.with_keys, me)


# --- What the above is checked against ---------------------------------------------


def _from(identity: Any) -> OwnIdentity:
    from .team_vault_client import _value, identity_encryption_secret, identity_signing_seed

    return OwnIdentity(
        str(_value(identity, "identity_id")), int(_value(identity, "user_id")),
        bytes(identity_signing_seed(identity)), bytes(identity_encryption_secret(identity)))


def _me(client: TeamVaultClient) -> OwnIdentity:
    me = own_identity(client)
    if me is None:
        raise crypto.UnknownSignerError("vault version creator is not pinned")
    return me


def trusted(client: TeamVaultClient, wire: Mapping[str, Any]) -> TrustedIdentity:
    return trust_identity(
        wire, user_id=wire.get("user_id"), pinned=client._pins.verify_identity(wire), bound_ids=frozenset())


def _exposed(client: TeamVaultClient, me: OwnIdentity) -> bool:
    return client._state.is_identity_exposed(me.fingerprint, signing_key=me.sig_public_key)


def _check_own_keys(client: TeamVaultClient, vault: Mapping[str, Any], me: OwnIdentity) -> None:
    """Raise if the answer shows other keys for us than this computer makes, or none any more."""
    listed = (identities_of(vault) or {}).get(me.identity_id)
    if isinstance(listed, Mapping):
        check_own_record(me, listed, published=client._state.published_keys(me.fingerprint))


def signers(client: TeamVaultClient, vault: Mapping[str, Any], me: OwnIdentity) -> Signers:
    """The current members this computer trusts, from the roster of a verified read."""
    members: dict[str, Member] = {}
    identities = identities_of(vault) or {}
    gone = client.roster.gone(vault)
    personal = str(vault.get("scope", "")).startswith("user:")
    for entry in () if personal else vault.get("roster") or ():
        shown = entry.get("identity") if isinstance(entry, Mapping) else None
        if not isinstance(shown, Mapping):
            continue
        identity_id = str(shown.get("identity_id"))
        listed = identities.get(identity_id)
        if identity_id == me.identity_id:
            identity = me.public
        elif gone.get(identity_id) in ("retired", "erased"):
            continue  # nothing it signs counts as a current member's
        elif isinstance(listed, Mapping) and client._pins.is_pinned(listed) and not client.roster.waits(listed):
            identity = trusted(client, listed)
        else:
            continue
        members[identity_id] = Member(
            identity, str(entry.get("role")),
            compromised=gone.get(identity_id) == "compromised")
    return Signers(
        members=tuple(members.values()), me=me.public,
        compromised_fingerprints=client._state.compromised_identities(),
        compromised_signing_keys=client._state.compromised_signing_keys(),
    )
